"""Background jobs: run an action after the request that started it has returned.

In memory only (a restart forgets them; the audit log is the durable record).
"""
import asyncio
import logging
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Awaitable, Callable

from wakeboard.actions import StageResult

log = logging.getLogger(__name__)

KEEP = 50
CLOSE_TIMEOUT = 8.0  # inside the 10 s that `docker stop` waits

# progress(device_name, stage): called for every stage as it happens
JobProgress = Callable[[str, StageResult], None]

RUNNING, OK, FAILED, CANCELLED = "running", "ok", "failed", "cancelled"


@dataclass
class Job:
    kind: str
    target: str
    title: str
    devices: list[str]
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    state: str = RUNNING
    stages: list[dict] = field(default_factory=list)
    error: str | None = None
    results: dict | None = None
    started_at: float = 0.0
    finished_at: float | None = None
    elapsed_s: float = 0.0  # computed here: the clocks of server and browser may differ
    cancelled_by: str | None = None  # who asked for it; the job may still be cleaning up


def cancel_note(kind: str, stages: list[dict]) -> str:
    """What a cancel left behind on one device. Cancelling stops the waiting and the later
    steps; what was already sent stays sent, and this says so."""
    done = {s["stage"]: s["detail"] for s in stages if s["ok"]}
    if kind == "wake_check":
        return "nothing was changed on the machine"
    if kind == "enable_wol":
        return "the network settings may be partly changed; run the Wake-on-LAN check to see"
    if kind == "wake" or "magic_packet" in done:
        return ("the wake signal was already sent, so the machine may still start" if "magic_packet" in done
                else "no wake signal was sent")
    guests = "guests" in done and done["guests"] != "no running guests"
    guests_over = guests and (done.get("guest_wait") == "all guests stopped" or "verify_stopped" in done)
    stopped = ("its virtual machines and containers were stopped" if guests_over else
               "its virtual machines and containers were already told to stop, so some may be off") if guests else ""
    if kind == "switch_os":
        cleared = next((s for s in stages if s["stage"] == "clear_entry"), None)
        if "restart" in done and cleared is None:
            return "the restart was already sent, so the machine may still start the other system"
        if "boot_entry" in done and cleared is None:
            return ("the restart may already have been sent; if it was not, the next restart still starts "
                    "the other system")
        return "; ".join(t for t in ("the machine was not restarted", stopped,
                                     cleared["detail"] if cleared else "") if t)
    if "down" in done and kind == "wake_test":
        return "the machine is off and no wake signal was sent; wake it to get it back"
    command, verb = ("restart", "restart") if kind == "reboot" else ("shutdown", "turn off")
    if ("reboot" if kind == "reboot" else "shutdown") in done:
        return f"the {command} command was already sent, so the machine will still {verb}"
    if guests and not guests_over:
        return f"the machine itself was not told to {verb}, but {stopped}"
    if "precheck" in done:
        return "; ".join(t for t in (f"the {command} command may already have been sent, so check the machine",
                                     stopped) if t)
    return "nothing was sent to the machine"


def _problem(results: dict) -> str | None:
    """One line that says what went wrong, from per-device results."""
    out = []
    for name, r in results.items():
        if r.get("ok"):
            continue
        bad = next((s for s in r.get("stages") or [] if not s["ok"]), None)
        text = r.get("error") or (bad and (bad["detail"] or f"{bad['stage']} failed")) or "failed"
        out.append(f"{name}: {text}" if len(results) > 1 else text)
    return "; ".join(out) or None


class JobManager:
    def __init__(self, keep: int = KEEP, clock=time.time, monotonic=time.monotonic):
        self.keep, self._clock, self._mono = keep, clock, monotonic
        self._jobs: dict[str, Job] = {}                  # oldest first
        # job id -> (task, monotonic start); these references keep the tasks alive
        self._running: dict[str, tuple[asyncio.Task, float]] = {}

    def start(self, kind: str, target: str, title: str, devices: list[str],
              run: Callable[[JobProgress], Awaitable[dict]], done: dict | None = None) -> Job:
        """Run `run(progress)` in the background. It returns per-device result dicts.
        `done`: where it puts each of those as soon as it has it, so that a cancelled bulk
        job still knows how the finished devices ended."""
        job = Job(kind, target, title, list(devices), started_at=self._clock())

        def progress(device: str, s: StageResult) -> None:
            job.stages.append({"device": device, **asdict(s), "at": self._clock()})

        async def go() -> dict:
            return await run(progress)

        self._jobs[job.id] = job
        task = asyncio.create_task(go(), name=f"job {kind} {target}")
        self._running[job.id] = (task, self._mono())
        # A done callback, not code inside the task: it also runs when the task is
        # cancelled before its first step.
        task.add_done_callback(lambda t: self._finish(job, t, done or {}))
        self._prune()
        return job

    def _finish(self, job: Job, task: asyncio.Task, done: dict) -> None:
        job.elapsed_s = self._elapsed(job)
        self._running.pop(job.id, None)
        job.finished_at = self._clock()
        job.state = FAILED
        if task.cancelled() and job.cancelled_by:
            job.state, job.error = CANCELLED, f"cancelled by {job.cancelled_by}"
            job.results = {n: done.get(n) or self._cancelled_result(job, n) for n in job.devices}
        elif task.cancelled():
            job.error = "interrupted: Wakeboard stopped before this finished"
        elif (e := task.exception()) is not None:  # nobody awaits the task: log it here
            log.error("job %s (%s) failed unexpectedly", job.id, job.title, exc_info=e)
            job.error = "internal error; see the server logs"
        else:
            job.results = task.result()
            job.error = _problem(job.results)
            if job.error is None:
                job.state = OK
        self._prune()

    @staticmethod
    def _cancelled_result(job: Job, name: str) -> dict:
        stages = [{k: s[k] for k in ("stage", "ok", "detail")} for s in job.stages if s["device"] == name]
        note = cancel_note(job.kind, stages)
        return {"ok": False, "cancelled": True, "stages": stages, "note": note, "error": f"{job.error}: {note}"}

    def cancel(self, job_id: str, by: str) -> asyncio.Task | None:
        """Cancel one running job, all of its devices. Returns its task, which may still need
        a moment to clean up, or None if no such job is running. Asking twice is harmless:
        the clean-up is never cancelled."""
        if job_id not in self._running:
            return None
        job, task = self._jobs[job_id], self._running[job_id][0]
        if job.cancelled_by is None and task.cancel(f"cancelled by {by}"):
            job.cancelled_by = by
        return task

    def _elapsed(self, job: Job) -> float:
        r = self._running.get(job.id)
        return round(self._mono() - r[1], 1) if r else job.elapsed_s

    def _prune(self) -> None:
        """Forget the oldest finished jobs; a running job is never forgotten."""
        for job in [j for j in self._jobs.values() if j.state != RUNNING]:
            if len(self._jobs) <= self.keep:
                return
            del self._jobs[job.id]

    def _dict(self, job: Job) -> dict:
        return {**asdict(job), "elapsed_s": self._elapsed(job)}

    def get(self, job_id: str) -> dict | None:
        job = self._jobs.get(job_id)
        return self._dict(job) if job else None

    def list(self) -> list[dict]:
        """Newest first, running and finished."""
        return [self._dict(j) for j in reversed(self._jobs.values())]

    async def wait(self, job_id: str) -> dict:
        """Results of a job started just now. If the waiting caller goes away, the job goes on.
        If someone cancels the job, the results say so."""
        job, task = self._jobs[job_id], self._running[job_id][0]
        await asyncio.wait([task])   # does not cancel the task when this wait is cancelled
        if task.cancelled() and job.state == CANCELLED:
            return job.results
        return task.result()

    async def close(self, timeout: float = CLOSE_TIMEOUT) -> None:
        """Cancel every running job and give it a moment to clean up."""
        tasks = [t for t, _ in self._running.values()]
        for job_id, (t, _) in self._running.items():
            if self._jobs[job_id].cancelled_by is None:   # else it is cleaning up already
                t.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=timeout)
            await asyncio.sleep(0)  # let the done callbacks run
