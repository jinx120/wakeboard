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

RUNNING, OK, FAILED = "running", "ok", "failed"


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
              run: Callable[[JobProgress], Awaitable[dict]]) -> Job:
        """Run `run(progress)` in the background. It returns per-device result dicts."""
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
        task.add_done_callback(lambda t: self._finish(job, t))
        self._prune()
        return job

    def _finish(self, job: Job, task: asyncio.Task) -> None:
        job.elapsed_s = self._elapsed(job)
        self._running.pop(job.id, None)
        job.finished_at = self._clock()
        job.state = FAILED
        if task.cancelled():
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
        """Results of a job started just now. If the waiting caller goes away, the job goes on."""
        return await asyncio.shield(self._running[job_id][0])

    async def close(self, timeout: float = CLOSE_TIMEOUT) -> None:
        """Cancel every running job and give it a moment to clean up."""
        tasks = [t for t, _ in self._running.values()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=timeout)
            await asyncio.sleep(0)  # let the done callbacks run
