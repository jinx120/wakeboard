"""Power actions: wake, shutdown (plain / graceful Proxmox), reboot, OS switch.

Every action is a sequence of stages. A failed stage stops the later stages and
the overall result is ok only if every stage was ok, so an action never reports
success for a host that did not actually reach the requested state.

Guest IDs used in commands only ever come from parse_qm_list / parse_pct_list,
which return ints; raw remote text never reaches a command line.
"""
import asyncio
import contextlib
import logging
import re
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Iterable

import asyncssh

from wakeboard import bootswitch
from wakeboard.devices import VALID_SHUTDOWN_MODES, Device
from wakeboard.ssh import AuthFailed, ConnectFailed, HostKeyChanged, RunResult, SudoRequired
from wakeboard.status import answering
from wakeboard.wol import send_magic

log = logging.getLogger(__name__)

Progress = Callable[["StageResult"], None]


@dataclass
class StageResult:
    stage: str
    ok: bool
    detail: str = ""


@dataclass
class ActionResult:
    ok: bool
    stages: list[StageResult]


LOCKED = "action in progress"

# Errors that mean "the host is not reachable (yet) / the connection went away".
_TRANSIENT = (OSError, asyncio.TimeoutError, asyncssh.Error, ConnectFailed)
# Errors that will not fix themselves by retrying.
_PERMANENT = (HostKeyChanged, SudoRequired, asyncssh.PermissionDenied, AuthFailed)
# Errors that must never be read as a shutdown-induced connection drop: they all
# mean the command was never delivered (ConnectFailed is transient while booting).
_NOT_A_DROP = (*_PERMANENT, ConnectFailed, ConnectionRefusedError)

# "down" needs a sustained run of failed probes, so a ping blip is never read as off.
DOWN_PROBES = 3
DOWN_SECONDS = 10.0

# OS switch: consecutive SSH port probes that count as "left" / "came back".
SWITCH_PROBES = 2
# A system can still answer for a moment while it shuts down; no computer restarts this
# fast, so an answer from the old system before this is not "it came back".
SWITCH_GRACE = 15.0

_VMID = re.compile(r"[1-9][0-9]{0,8}")


def _parse_running(text: str, status_col: int) -> list[int]:
    ids: list[int] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) <= status_col:
            continue
        if not _VMID.fullmatch(parts[0]):  # header line or anything unexpected
            continue
        if parts[status_col] == "running":
            ids.append(int(parts[0]))
    return ids


def parse_qm_list(text: str) -> list[int]:
    """Running VM IDs from `qm list` (columns: VMID NAME STATUS ...)."""
    return _parse_running(text, 2)


def parse_pct_list(text: str) -> list[int]:
    """Running container IDs from `pct list` (columns: VMID Status [Lock] Name)."""
    return _parse_running(text, 1)


def _short(r: RunResult) -> str:
    text = (r.stderr.strip() or r.stdout.strip())[:300]
    return f"exit {r.exit}: {text}" if text else f"exit {r.exit}"


def _err(e: BaseException) -> str:
    return f"{type(e).__name__}: {e}" if str(e) else type(e).__name__


def _restart_cmd(device: Device) -> str:
    return "shutdown /r /t 0" if device.type == "windows" else "reboot"


class _Abort(Exception):
    """Stop polling a stage now with this detail (permanent failure)."""


class Actions:
    poll_interval: float = 5.0
    down_interval: float = 2.0  # short, so a fast reboot's down window is not missed
    arrive_interval: float = 3.0
    force_stop_timeout: float = 60.0
    cmd_timeout: float = 30.0

    def __init__(self, runner, prober, settings, sleep=asyncio.sleep, clock=time.monotonic,
                 wol=None):
        self.runner = runner
        self.prober = prober
        self.settings = settings
        self.sleep = sleep
        self.clock = clock
        self._wol = wol
        self._locks: dict[str, asyncio.Lock] = {}

    # ---- plumbing --------------------------------------------------------

    def _lock(self, device: Device) -> asyncio.Lock:
        key = device.id or device.name
        return self._locks.setdefault(key, asyncio.Lock())

    async def _locked(self, devices: Iterable[Device], fn) -> ActionResult:
        """Run fn() holding the lock of every device, or refuse at once. It never waits for
        a lock, so it cannot deadlock."""
        by_key = {d.id or d.name: d for d in devices}  # each lock once: they are not reentrant
        locks = [self._lock(by_key[k]) for k in sorted(by_key)]
        if any(lock.locked() for lock in locks):
            return ActionResult(ok=False, stages=[StageResult("lock", False, LOCKED)])
        # An unlocked asyncio.Lock with no waiters is acquired without yielding,
        # so the check above and these acquires cannot interleave with another task.
        async with contextlib.AsyncExitStack() as held:
            for lock in locks:
                await held.enter_async_context(lock)
            return await fn()

    @staticmethod
    def _emit(stages: list[StageResult], progress: Progress | None, s: StageResult) -> bool:
        stages.append(s)
        if progress is not None:
            try:
                progress(s)
            except Exception:
                log.exception("progress callback failed for stage %s", s.stage)
        return s.ok

    @staticmethod
    def _priv(device: Device, cmd: str) -> str:
        if device.type == "windows":
            return cmd  # OpenSSH on Windows: no sudo
        return cmd if device.ssh_user == "root" else f"sudo -n {cmd}"

    async def _run_priv(self, device: Device, cmd: str, timeout: float = 30) -> RunResult:
        full = self._priv(device, cmd)
        r = await self.runner.run(device, full, timeout=timeout)
        if device.ssh_user != "root" and device.type != "windows":
            out = f"{r.stdout}\n{r.stderr}".lower()
            if "a password is required" in out or (r.exit != 0 and "sudo:" in out):
                raise SudoRequired(
                    f"sudo on {device.name} needs a password for user {device.ssh_user!r} "
                    f"(running {cmd!r}); grant passwordless sudo (NOPASSWD) for it or use root")
        return r

    def _remaining(self, deadline: float) -> float:
        return max(deadline - self.clock(), 0.0)

    def _cmd_timeout(self, deadline: float) -> float:
        return max(min(self.cmd_timeout, self._remaining(deadline)), 1.0)

    async def _nap(self, deadline: float, interval: float) -> None:
        """Sleep `interval`, but never past `deadline`."""
        await self.sleep(min(interval, self._remaining(deadline)) or interval)

    async def _poll(self, check: Callable[[], Awaitable[bool]], deadline: float,
                    interval: float) -> tuple[bool, str]:
        """Run check() until it returns True or `deadline` passes."""
        start = self.clock()
        last = ""
        while True:
            try:
                if await check():
                    return True, ""
            except _Abort as e:
                return False, str(e)
            except _TRANSIENT as e:
                last = _err(e)
            if self.clock() >= deadline:
                waited = self.clock() - start
                return False, f"timed out after {waited:g}s" + (f" ({last})" if last else "")
            await self._nap(deadline, interval)

    async def _probe(self, device: Device) -> bool | None:
        """True/False from the prober; None if the probe itself failed (unknown)."""
        try:
            return bool(await self.prober.is_up(device))
        except Exception as e:
            log.warning("probe of %s failed: %s", device.name, _err(e))
            return None

    async def _wait_up(self, device: Device, deadline: float,
                       others: list[Device] = ()) -> tuple[bool, str]:
        async def up() -> bool:
            if await self._probe(device) is True:  # unknown is not up
                return True
            other = await self._running_sibling(device, others)
            if other is not None:
                raise _Abort(f"machine started {other.label} instead; switch to {device.label} from there")
            return False
        return await self._poll(up, deadline, self.poll_interval)

    async def _wait_down(self, device: Device) -> tuple[bool, str]:
        """Confirm the host is off: >= DOWN_PROBES consecutive not-up probes spanning
        >= DOWN_SECONDS. An up probe or a probe error resets the streak."""
        timeout = self.settings.shutdown_timeout
        deadline = self.clock() + timeout
        streak, since, last = 0, 0.0, None
        while True:
            last = await self._probe(device)
            if last is False:
                if streak == 0:
                    since = self.clock()
                streak += 1
                if streak >= DOWN_PROBES and self.clock() - since >= DOWN_SECONDS:
                    return True, f"no response for {self.clock() - since:g}s"
            else:
                streak = 0
            if self.clock() >= deadline:
                why = {True: "host still up", None: "probe failing, state unknown",
                       False: "host not down long enough to confirm"}[last]
                return False, f"{why} after {timeout:g}s"
            await self._nap(deadline, self.down_interval)

    async def _precheck(self, device, stages, progress) -> bool:
        up = await self._probe(device)
        if up is None:
            self._emit(stages, progress, StageResult("precheck", False, "probe failed; state unknown"))
            return False
        if not up:
            self._emit(stages, progress, StageResult("precheck", False, "already down"))
            return False
        return self._emit(stages, progress, StageResult("precheck", True))

    async def _power_cmd(self, device: Device, cmd: str) -> tuple[bool, str]:
        """Issue a command that is expected to kill our own SSH connection.

        Only a drop AFTER the command was sent (an error once the session is open,
        or no exit status) is the expected outcome. Connect-phase errors
        (ConnectFailed: timeout, refused, no route, auth, session open), host-key
        and sudo problems, and a real nonzero exit all fail the stage.
        """
        try:
            r = await self._run_priv(device, cmd)
        except SudoRequired:
            raise
        except _NOT_A_DROP as e:
            return False, f"command not delivered: {e}" if str(e) else _err(e)
        except _TRANSIENT as e:
            return True, f"connection dropped ({_err(e)})"
        if r.exit == 0:
            return True, ""
        if r.exit == -1:
            return True, "connection dropped (no exit status)"
        return False, _short(r)

    # ---- wake ------------------------------------------------------------

    async def wake(self, device: Device, progress: Progress | None = None,
                   siblings: Iterable[Device] = ()) -> ActionResult:
        """`siblings`: the other systems of a dual-boot machine. If one of them is running,
        nothing is sent; if one of them starts instead, the wait ends."""
        others = list(siblings)
        return await self._locked([device], lambda: self._wake(device, others, progress))

    async def _running_sibling(self, device: Device, others: list[Device]) -> Device | None:
        up = await answering(self.prober, [device, *others]) if others else []
        return None if not up or up[0] is device else up[0]

    async def _wake(self, device: Device, others: list[Device], progress) -> ActionResult:
        stages: list[StageResult] = []
        # One deadline for the whole wake, shared by every polled stage.
        deadline = self.clock() + self.settings.wake_timeout

        def done() -> ActionResult:
            return ActionResult(ok=all(s.ok for s in stages), stages=stages)

        running = await self._running_sibling(device, others)
        if running is not None:
            self._emit(stages, progress, StageResult(
                "sibling", False, f"machine is running {running.label}; switch instead"))
            return done()
        if not device.mac:
            self._emit(stages, progress, StageResult("magic_packet", False, "no MAC address configured"))
            return done()
        try:
            (self._wol or send_magic)(device.mac, broadcast=device.broadcast, repeat=3)
        except (OSError, ValueError) as e:
            self._emit(stages, progress, StageResult("magic_packet", False, _err(e)))
            return done()
        if not self._emit(stages, progress, StageResult("magic_packet", True,
                                                        f"3 packets to {device.broadcast or '255.255.255.255'}")):
            return done()

        ok, detail = await self._wait_up(device, deadline, others)
        if not self._emit(stages, progress, StageResult("ping", ok, detail)):
            return done()

        async def ssh_ok() -> bool:
            try:
                r = await self.runner.run(device, "true", timeout=self._cmd_timeout(deadline))
            except _PERMANENT as e:
                raise _Abort(_err(e)) from None
            return r.exit == 0

        ok, detail = await self._poll(ssh_ok, deadline, self.poll_interval)
        if not self._emit(stages, progress, StageResult("ssh", ok, detail)):
            return done()

        if device.type == "proxmox":
            async def pvesh_ok() -> bool:
                try:
                    r = await self._run_priv(device, "pvesh get /version",
                                             timeout=self._cmd_timeout(deadline))
                except _PERMANENT as e:
                    raise _Abort(_err(e)) from None
                return r.exit == 0

            ok, detail = await self._poll(pvesh_ok, deadline, self.poll_interval)
            self._emit(stages, progress, StageResult("pvesh", ok, detail))
        return done()

    # ---- shutdown --------------------------------------------------------

    async def shutdown(self, device: Device, mode: str | None = None,
                       progress: Progress | None = None) -> ActionResult:
        mode = mode or device.shutdown_mode
        if mode not in VALID_SHUTDOWN_MODES:
            raise ValueError(f"invalid shutdown mode: {mode!r}")
        return await self._locked([device], lambda: self._shutdown(device, mode, progress))

    async def _shutdown(self, device: Device, mode: str, progress) -> ActionResult:
        stages: list[StageResult] = []

        def done() -> ActionResult:
            return ActionResult(ok=all(s.ok for s in stages), stages=stages)

        if mode == "graceful-proxmox" and device.type != "proxmox":
            self._emit(stages, progress, StageResult(
                "mode", False, "graceful-proxmox shutdown is only valid for proxmox devices"))
            return done()
        if not await self._precheck(device, stages, progress):
            return done()
        if mode == "graceful-proxmox" and not await self._stop_guests(device, stages, progress):
            return done()

        ok, detail = await self._power_cmd(
            device, "shutdown /s /t 0" if device.type == "windows" else "shutdown -h now")
        if not self._emit(stages, progress, StageResult("shutdown", ok, detail)):
            return done()
        ok, detail = await self._wait_down(device)
        self._emit(stages, progress, StageResult("down", ok, detail))
        return done()

    async def _list_guests(self, device: Device) -> tuple[list[int], list[int]]:
        """(running VM ids, running CT ids). Raises RuntimeError if either listing fails."""
        qm = await self._run_priv(device, "qm list")
        if qm.exit != 0:
            raise RuntimeError(f"qm list failed: {_short(qm)}")
        pct = await self._run_priv(device, "pct list")
        if pct.exit != 0:
            raise RuntimeError(f"pct list failed: {_short(pct)}")
        return parse_qm_list(qm.stdout), parse_pct_list(pct.stdout)

    async def _stop_guests(self, device: Device, stages, progress) -> bool:
        try:
            vms, cts = await self._list_guests(device)
        except SudoRequired:
            raise
        except (RuntimeError, *_TRANSIENT, *_PERMANENT) as e:
            return self._emit(stages, progress, StageResult("guests", False, str(e) or _err(e)))
        targets = [("qm", i) for i in vms] + [("pct", i) for i in cts]
        if not targets:
            return self._emit(stages, progress, StageResult("guests", True, "no running guests"))
        self._emit(stages, progress, StageResult(
            "guests", True, f"running: qm {vms or '-'}, pct {cts or '-'}"))

        timeout = int(self.settings.guest_timeout)
        deadline = self.clock() + timeout
        sem = asyncio.Semaphore(4)  # stay well under sshd MaxStartups

        async def ask(tool: str, gid: int) -> str | None:
            async with sem:
                try:
                    # --timeout makes qm/pct return on their own; a nonzero exit or a
                    # runner timeout just means "still stopping" (handled below).
                    r = await self._run_priv(device, f"{tool} shutdown {int(gid)} --timeout {timeout}",
                                             timeout=timeout + self.cmd_timeout)
                except SudoRequired:
                    raise
                except (*_TRANSIENT, *_PERMANENT) as e:
                    return f"{tool} {gid}: {_err(e)}"
                return None if r.exit == 0 else f"{tool} {gid}: {_short(r)}"

        # return_exceptions: every request finishes before any error is re-raised,
        # so nothing is left running behind our back.
        results = await asyncio.gather(*(ask(t, g) for t, g in targets), return_exceptions=True)
        for r in results:
            if isinstance(r, BaseException):
                raise r
        notes = [n for n in results if n]
        self._emit(stages, progress, StageResult(
            "guest_shutdown", True, f"requested {len(targets)}" + (f"; {'; '.join(notes)}" if notes else "")))

        remaining = list(targets)
        while True:
            try:
                vms_now, cts_now = await self._list_guests(device)
            except SudoRequired:
                raise
            except (RuntimeError, *_TRANSIENT, *_PERMANENT):
                pass  # unknown this round; keep the last known set
            else:
                running = {("qm", i) for i in vms_now} | {("pct", i) for i in cts_now}
                remaining = [t for t in targets if t in running]
            if not remaining or self.clock() >= deadline:
                break
            await self._nap(deadline, self.poll_interval)

        if not remaining:
            self._emit(stages, progress, StageResult("guest_wait", True, "all guests stopped"))
            return True
        names = ", ".join(f"{t} {g}" for t, g in remaining)
        self._emit(stages, progress, StageResult(
            "guest_wait", True, f"{len(remaining)} still running after {timeout:g}s: {names}"))

        failures = []
        for tool, gid in remaining:
            try:
                r = await self._run_priv(device, f"{tool} stop {int(gid)} --overrule-shutdown 1",
                                         timeout=self.force_stop_timeout)
            except SudoRequired:
                raise
            except (*_TRANSIENT, *_PERMANENT) as e:
                failures.append(f"{tool} {gid}: {_err(e)}")
                continue
            if r.exit != 0:
                failures.append(f"{tool} {gid}: {_short(r)}")
        if failures:
            return self._emit(stages, progress, StageResult(
                "force_stop", False, "not shutting down host; " + "; ".join(failures)))
        self._emit(stages, progress, StageResult("force_stop", True, f"force-stopped {names}"))

        # Re-list once: the host is only shut down if no guest at all is running.
        try:
            vms_now, cts_now = await self._list_guests(device)
        except SudoRequired:
            raise
        except (RuntimeError, *_TRANSIENT, *_PERMANENT) as e:
            return self._emit(stages, progress, StageResult(
                "verify_stopped", False, f"not shutting down host; cannot verify guests: {str(e) or _err(e)}"))
        if vms_now or cts_now:
            return self._emit(stages, progress, StageResult(
                "verify_stopped", False,
                f"not shutting down host; still running: qm {vms_now or '-'}, pct {cts_now or '-'}"))
        return self._emit(stages, progress, StageResult("verify_stopped", True, "no running guests"))

    # ---- reboot ----------------------------------------------------------

    async def reboot(self, device: Device, progress: Progress | None = None) -> ActionResult:
        return await self._locked([device], lambda: self._reboot(device, progress))

    async def _reboot(self, device: Device, progress) -> ActionResult:
        stages: list[StageResult] = []

        def done() -> ActionResult:
            return ActionResult(ok=all(s.ok for s in stages), stages=stages)

        if not await self._precheck(device, stages, progress):
            return done()
        ok, detail = await self._power_cmd(device, _restart_cmd(device))
        if not self._emit(stages, progress, StageResult("reboot", ok, detail)):
            return done()
        # Confirm the transition: sustained down first, then up again.
        ok, detail = await self._wait_down(device)
        if not self._emit(stages, progress, StageResult("down", ok, detail)):
            return done()
        ok, detail = await self._wait_up(device, self.clock() + self.settings.wake_timeout)
        self._emit(stages, progress, StageResult("up", ok, detail))
        return done()

    # ---- OS switch ---------------------------------------------------------

    async def switch_os(self, target: Device, siblings: Iterable[Device],
                        progress: Progress | None = None) -> ActionResult:
        """Restart a dual-boot machine into `target`. `siblings` are its other systems
        (listing the target among them is harmless). Holds the locks of all of them."""
        others = [d for d in siblings if (d.id or d.name) != (target.id or target.name)]
        return await self._locked([target, *others], lambda: self._switch_os(target, others, progress))

    async def _switch_os(self, target: Device, others: list[Device], progress) -> ActionResult:
        stages: list[StageResult] = []

        def emit(stage: str, ok: bool, detail: str = "") -> bool:
            return self._emit(stages, progress, StageResult(stage, ok, detail))

        def done() -> ActionResult:
            return ActionResult(ok=all(s.ok for s in stages), stages=stages)

        up = await answering(self.prober, [target, *others])
        if len(up) > 1:  # e.g. both systems got the same address: we cannot tell them apart
            emit("find", False, f"{' and '.join(d.label for d in up)} both answer, but only one can be "
                                "running; give each its own address")
            return done()
        if not up:
            emit("find", False, "machine is off; wake it first")
            return done()
        source = up[0]
        if source is target:
            emit("find", True, "already running")
            return done()
        emit("find", True, f"running {source.label}")

        # Looked up before any guest is stopped: a wrong boot entry name must not cost uptime.
        try:
            ref = await bootswitch.find_entry(self._run_priv, source, target.boot_entry)
        except (bootswitch.BootEntryError, *_TRANSIENT, *_PERMANENT) as e:
            emit("boot_entry", False, str(e) or _err(e))
            return done()
        if source.type == "proxmox" and source.shutdown_mode == "graceful-proxmox":
            try:
                if not await self._stop_guests(source, stages, progress):
                    return done()
            except SudoRequired as e:
                emit("guests", False, str(e))
                return done()

        # From here the next start may go to the target. Unless the restart was delivered,
        # take that back on every way out, so a later normal restart is not redirected.
        armed = True
        try:
            try:
                await bootswitch.set_once(self._run_priv, source, ref)
            except (bootswitch.BootEntryError, *_TRANSIENT, *_PERMANENT) as e:
                emit("boot_entry", False, str(e) or _err(e))
                return done()
            emit("boot_entry", True, f"next start: {target.boot_entry}")

            try:
                ok, detail = await self._power_cmd(source, _restart_cmd(source))
            except SudoRequired as e:
                ok, detail = False, str(e)
            except asyncio.CancelledError:
                armed = False  # perhaps delivered: clearing now could start the wrong system
                raise
            armed = not ok
            if not emit("restart", ok, detail):
                return done()

            ok, detail = await self._wait_left(source)
            armed = not ok  # it never restarted
            if not emit("leave", ok, detail):
                return done()
        finally:
            if armed:
                cleared = await bootswitch.clear(self._run_priv, source)
                emit("clear_entry", cleared, "one-time boot entry cleared" if cleared else
                     f"could not clear the one-time boot entry; the next restart may start {target.label}")

        ok, detail = await self._wait_arrival(target, others)
        emit("arrive", ok, detail)
        return done()

    async def _wait_left(self, source: Device) -> tuple[bool, str]:
        timeout = self.settings.shutdown_timeout
        deadline = self.clock() + timeout
        misses = 0
        while True:
            misses = 0 if await answering(self.prober, [source]) else misses + 1
            if misses >= SWITCH_PROBES:
                return True, f"{source.label} stopped"
            if self.clock() >= deadline:
                return False, f"{source.label} still running after {timeout:g}s"
            await self._nap(deadline, self.down_interval)

    async def _wait_arrival(self, target: Device, others: list[Device]) -> tuple[bool, str]:
        start = self.clock()
        deadline = start + self.settings.wake_timeout
        streak = {d.name: 0 for d in others}
        while True:
            up = {d.name for d in await answering(self.prober, [target, *others])}
            if target.name in up:
                return True, f"{target.label} is up"
            for d in others:
                streak[d.name] = streak[d.name] + 1 if d.name in up else 0
                if streak[d.name] >= SWITCH_PROBES and self.clock() - start >= SWITCH_GRACE:
                    return False, f"came back in {d.label} instead"
            if self.clock() >= deadline:
                return False, f"neither system answered within {self.settings.wake_timeout:g}s"
            await self._nap(deadline, self.arrive_interval)
