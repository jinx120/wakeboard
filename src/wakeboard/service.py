"""Service facade: the one place that decides what is safe to run.

The REST API, MCP server and web UI are thin adapters over Service. Service
owns the safety rules (bulk confirmation, self-device protection, run_command
gating), audits every action and refusal, and turns SSH/connect errors into
per-device failed results instead of exceptions.
"""
import asyncio
import contextlib
import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Awaitable, Callable, Iterable

from wakeboard.actions import ActionResult, StageResult
from wakeboard.devices import VALID_SHUTDOWN_MODES, Device, siblings as _siblings
from wakeboard.actions import LOCKED
from wakeboard.jobs import RUNNING, Job, JobManager, JobProgress
from wakeboard.ssh import ConnectFailed, HostKeyChanged, SudoRequired
from wakeboard.status import InfoCache, answering, collect_info as _collect_info
from wakeboard.targets import NoDevices, UnknownTarget, is_bulk, resolve_targets
from wakeboard.wolenable import PRESETS, enable_wol as _enable_wol
from wakeboard.wolcheck import adopt_mac, WolReport, wake_test as _wake_test, wol_check as _wol_check

log = logging.getLogger(__name__)

MAX_OUTPUT = 64 * 1024        # per stream, characters
MAX_CMD = 4096
RUN_COMMAND_TIMEOUT = 120
# handoffs: sesctl (github.com/jinx120/sesctl) on the device does the work, as the SSH user
SESCTL = "~/.local/share/sesctl/bin/sesctl"
HANDOFF_NAME = r"^[a-z0-9][a-z0-9-]{0,39}$"
MAX_HANDOFF = 60_000          # characters; sesctl's own limit is 256 KiB, whatever the alphabet
HANDOFF_TIMEOUT = 90
SELF_CACHE_TTL = 60.0
CANCEL_WAIT = 2.0             # seconds a cancel request waits for the job to clean up
INFO_TIMEOUT = 20             # one background fetch of a machine's numbers
INFO_RETRY = 300              # after a failed fetch, wait this long before the next one
INFO_CONCURRENCY = 4
_AUDIT_MAX = 500
_AUDIT_CMD = 120

# Failures that are part of normal operation: logged at WARNING, no traceback.
EXPECTED_ERRORS = (ConnectFailed, HostKeyChanged, SudoRequired)


class ConfirmationRequired(Exception):
    """A destructive bulk action was requested without confirm=True."""


class SelfTargetRefused(ConfirmationRequired):
    """The target is the machine Wakeboard runs on (or hosts it); needs confirm=True."""


class RunCommandDisabled(Exception):
    pass


class InvalidRequest(ValueError):
    pass


class UnknownJob(InvalidRequest):
    pass


class JobFinished(InvalidRequest):
    """Too late to cancel: the job is no longer running."""


class AuditUnavailable(Exception):
    """The pre-action audit row could not be written; nothing destructive was run."""


@dataclass
class Plan:
    """An action that passed every check (and has its attempt on record): `run(progress)`
    does it, as a job. `done` gets each device's result as soon as there is one."""
    kind: str
    target: str
    title: str
    devices: list[str]
    run: Callable[[JobProgress | None], Awaitable[dict]]
    done: dict = field(default_factory=dict)


def _on(progress: JobProgress | None, name: str):
    """The Actions progress callback for one device."""
    return (lambda s: progress(name, s)) if progress is not None else None


# ---- sqlite write serialization ------------------------------------------------

class LockedRepo:
    """DeviceRepo proxy that serializes writes on the shared connection.

    The connection is shared by the event loop and the threadpool; without a lock
    one thread's rollback could discard another thread's uncommitted write.
    """

    def __init__(self, repo, lock):
        self._inner, self.lock = repo, lock

    def add(self, d):
        with self.lock:
            return self._inner.add(d)

    def update(self, d):
        with self.lock:
            return self._inner.update(d)

    def remove(self, name):
        with self.lock:
            return self._inner.remove(name)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class LockedAudit:
    def __init__(self, audit, lock):
        self._inner, self.lock = audit, lock

    def record(self, caller, target, action, result):
        with self.lock:
            return self._inner.record(caller, target, action, result)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def host_key_ack_clearer(repo) -> Callable[[Device], None]:
    """SshRunner on_repin hook: persist host_key_ack=False once the acknowledged key
    is pinned, so a later key change is refused again instead of silently re-pinned."""
    def clear(device: Device) -> None:
        with getattr(repo, "lock", None) or contextlib.nullcontext():
            fresh = repo.get(device.name)
            if fresh is not None and fresh.host_key_ack:
                fresh.host_key_ack = False
                repo.update(fresh)
    return clear


# ---- self detection -------------------------------------------------------------

def _norm_ip(s: str) -> str | None:
    try:
        ip = ipaddress.ip_address(s.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


_FIB_TRIE = "/proc/net/fib_trie"
_IF_INET6 = "/proc/net/if_inet6"


def interface_ips(fib_trie=_FIB_TRIE, if_inet6=_IF_INET6) -> set[str]:
    """Every address assigned to a local interface (LAN, tailscale0, docker bridges,
    ...), read from procfs. IPv4: entries marked "/32 host LOCAL" in fib_trie (routed
    peers and broadcast entries are skipped). IPv6: every address in if_inet6.
    Missing or unreadable files (non-Linux) yield nothing."""
    ips: set[str] = set()
    try:
        prev = None
        for ln in open(fib_trie, encoding="ascii", errors="replace"):
            t = ln.strip()
            if t.startswith("|--"):
                prev = t[3:].strip()
            elif prev and t.startswith("/32 host LOCAL"):
                ips.add(prev)
    except OSError:
        pass
    try:
        for ln in open(if_inet6, encoding="ascii", errors="replace"):
            h = ln.split(None, 1)[0] if ln.strip() else ""
            if len(h) == 32:
                try:
                    ips.add(str(ipaddress.IPv6Address(int(h, 16))))
                except ValueError:
                    pass
    except OSError:
        pass
    return {i for i in ips if _norm_ip(i)}


def default_local_ips() -> set[str]:
    """IPs of this machine: every interface address (procfs), plus hostname lookup
    and the primary outbound address per family as fallbacks.

    With host networking the container sees the host's interfaces. A hypervisor
    that runs Wakeboard inside a VM is NOT detectable: mark it "self" by hand."""
    ips = {"127.0.0.1", "::1"} | interface_ips()
    name = socket.gethostname()
    try:
        for info in socket.getaddrinfo(name, None):
            ips.add(info[4][0])
    except OSError:
        pass
    # Primary outbound address for each family (connect() on UDP sends nothing).
    for fam, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((probe, 9))
                ips.add(s.getsockname()[0])
        except OSError:
            pass
    return ips


def default_resolve(host: str) -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return set()


def detect_self(devices: Iterable[Device], local_ips: Callable[[], Iterable[str]] = default_local_ips,
                resolve: Callable[[str], Iterable[str]] = default_resolve) -> set[str]:
    """Names of devices whose host is an address of this machine. Never persisted."""
    local = {n for n in (_norm_ip(i) for i in local_ips()) if n}
    found: set[str] = set()
    for d in devices:
        lit = _norm_ip(d.host)
        addrs = {lit} if lit else {n for n in (_norm_ip(a) for a in resolve(d.host)) if n}
        for a in addrs:
            if a in local or ipaddress.ip_address(a).is_loopback:
                found.add(d.name)
                break
    return found


# ---- result helpers ----------------------------------------------------------------

def _log_failure(what: str, name: str, e: BaseException) -> None:
    if isinstance(e, EXPECTED_ERRORS):
        log.warning("%s on %s failed: %s", what, name, _err(e))
    else:
        log.error("%s on %s failed unexpectedly", what, name, exc_info=e)


_Q = r"""(?:'[^']*'|"[^"]*"|[^\s'"]+)"""          # a quoted string or a bare word
_KEYS = r"(?:password|passwd|pwd|token|secret|api[_-]?key)"
_PW_TOOLS = re.compile(r"(?<![\w-])(?:sshpass|mysql|mysqladmin|mysqldump|psql)(?![\w-])")
_CURL = re.compile(r"(?<![\w-])curl(?![\w-])")

# Always applied, in order (quoted values before bare words, inside each regex).
_REDACT = [
    (re.compile(r"(?i)(authorization:\s*)((?:bearer|basic|token)\s+)?" + _Q), r"\1\2***"),
    (re.compile(r"(?i)\b(bearer\s+)(?!\*\*\*)[^\s'\"]+"), r"\1***"),
    (re.compile(r"(?i)((?<!\S)--?" + _KEYS + r"\s+)(?!-)" + _Q), r"\1***"),
    (re.compile(r"(?i)\b(" + _KEYS + r")(\s*[=:]\s*)" + _Q), r"\1\2***"),
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)[^\s@/]+@"), r"\1***@"),
    (re.compile(r"""(?<!\S)-p(?:'[^']*'|"[^"]*")"""), "-p***"),       # -p'secret' anywhere
]
# Only when a password-taking tool is in the command: -psecret and -p secret.
_REDACT_PW_TOOL = [
    (re.compile(r"(?<!\S)-p(?=[^\s*])" + _Q), "-p***"),
    (re.compile(r"(?<!\S)(-p\s+)(?!-)" + _Q), r"\1***"),
]
# Only for curl: -u/--user user:pass keeps the user.
_REDACT_CURL = [
    (re.compile(r"""(?<!\S)(-u|--user)(\s+|=)(['"])([^:'"]*):[^'"]*\3"""), r"\1\2\3\4:***\3"),
    (re.compile(r"""(?<!\S)(-u|--user)(\s+|=)([^\s:'"]*):[^\s'"]+"""), r"\1\2\3:***"),
]


def redact_cmd(cmd: str) -> str:
    """Audit form of a command: obvious secrets masked, cut to 120 chars plus
    '…(+N chars, sha256:<8 hex>)' (hash of the redacted text, so it leaks nothing).

    Redaction is best-effort: audit text masks common secret patterns only; do not
    rely on it for commands that carry credentials."""
    out = cmd or ""
    rules = list(_REDACT)
    if _PW_TOOLS.search(out):
        rules += _REDACT_PW_TOOL
    if _CURL.search(out):
        rules += _REDACT_CURL
    for rx, sub in rules:
        out = rx.sub(sub, out)
    if len(out) > _AUDIT_CMD:
        digest = hashlib.sha256(out.encode()).hexdigest()[:8]
        out = f"{out[:_AUDIT_CMD]}…(+{len(out) - _AUDIT_CMD} chars, sha256:{digest})"
    return out


def _err(e: BaseException) -> str:
    if isinstance(e, EXPECTED_ERRORS) and str(e):
        return str(e)[:_AUDIT_MAX]
    return (f"{type(e).__name__}: {e}" if str(e) else type(e).__name__)[:_AUDIT_MAX]


def _result_dict(res: ActionResult) -> dict:
    return {"ok": res.ok, "stages": [asdict(s) for s in res.stages], "error": None}


def _fail_dict(error: str) -> dict:
    return {"ok": False, "stages": [], "error": error}


def _summary(r: dict) -> str:
    if r.get("error"):
        return f"fail: {r['error']}"
    stages = r.get("stages") or []
    if r.get("ok"):
        detail = stages[-1]["detail"] if stages else ""
        return f"ok: {detail}" if detail else "ok"
    bad = next((s for s in stages if not s["ok"]), None)
    if bad is None:
        return "fail"
    return f"fail: {bad['stage']}: {bad['detail']}" if bad["detail"] else f"fail: {bad['stage']}"


def _truncate(s: str) -> tuple[str, bool]:
    return (s[:MAX_OUTPUT], True) if len(s) > MAX_OUTPUT else (s, False)


def _self_warning(name: str) -> str:
    return (f"WARNING: '{name}' is the machine Wakeboard runs on (or hosts it). "
            f"Powering it off or rebooting it takes Wakeboard offline, and Wakeboard "
            f"cannot wake its own host. Re-send with confirm=true only if you mean it.")


# ---- the facade ------------------------------------------------------------------------

class Service:
    def __init__(self, repo, audit, actions, runner, prober, state: dict, *,
                 lock=None, info_cache: InfoCache | None = None,
                 local_ips: Callable[[], Iterable[str]] = default_local_ips,
                 resolve: Callable[[str], Iterable[str]] = default_resolve,
                 collect_info=_collect_info, clock=time.monotonic,
                 jobs: JobManager | None = None):
        self.lock = lock if lock is not None else threading.RLock()
        self.repo = repo if isinstance(repo, LockedRepo) else LockedRepo(repo, self.lock)
        self.audit = audit if isinstance(audit, LockedAudit) else LockedAudit(audit, self.lock)
        self.actions = actions   # the ONE shared Actions instance (per-device locks)
        self.runner = runner
        self.prober = prober
        self.state = state       # shared with the Poller, mutated in place
        self.info_cache = info_cache or InfoCache()
        self.jobs = jobs or JobManager()
        self._local_ips, self._resolve = local_ips, resolve
        self._collect_info = collect_info
        self._wol_check = _wol_check
        self._enable_wol = _enable_wol
        self._wake_test = _wake_test
        self._clock = clock
        self._self_cache: tuple[float, frozenset, frozenset] | None = None
        self._info_tasks: dict[str, asyncio.Task] = {}
        self._info_failed: dict[str, float] = {}
        self._info_gen: dict[str, int] = {}
        self._info_sem: asyncio.Semaphore | None = None

    # -- self detection

    def detect_self(self, devices: Iterable[Device]) -> set[str]:
        return detect_self(devices, self._local_ips, self._resolve)

    async def _self_names(self, devices: list[Device]) -> set[str]:
        """Stored is_self flags plus runtime-detected self hosts (cached briefly)."""
        key = frozenset((d.name, d.host) for d in devices)
        now = self._clock()
        c = self._self_cache
        if c is None or c[1] != key or now - c[0] >= SELF_CACHE_TTL:
            detected = await asyncio.to_thread(self.detect_self, devices)
            c = self._self_cache = (now, key, frozenset(detected))
        return {d.name for d in devices if d.is_self} | set(c[2])

    # -- helpers

    def _audit(self, caller: str, target: str, action: str, result: str) -> None:
        try:
            self.audit.record(caller, str(target)[:200], action[:300], result[:_AUDIT_MAX])
        except Exception:
            log.exception("audit write failed (%s %s %s)", caller, target, action)

    def _audit_attempt(self, caller, target, action, confirm, devices, detail: str = "") -> None:
        # Written BEFORE the action: if it takes Wakeboard's own host down, the
        # intent is still on record even though no result row will follow.
        # Fails CLOSED: no record, no action. confirm=None: the action takes no confirm.
        names = ",".join(d.name for d in devices)
        text = "attempt:" + (f" confirm={confirm}" if confirm is not None else "") + f" targets={names}"
        if detail:
            text += f" | {detail}"
        try:
            self.audit.record(caller, str(target)[:200], action, text[:_AUDIT_MAX])
        except Exception as e:
            log.error("pre-action audit write failed; refusing %s of %s: %s", action, target, _err(e))
            raise AuditUnavailable(
                f"audit log unavailable; refusing to {action} '{target}' without a record") from e

    def _resolve_target(self, target: str, caller: str, action: str) -> list[Device]:
        try:
            return resolve_targets(self.repo, target)
        except (UnknownTarget, NoDevices) as e:
            self._audit(caller, target, action, f"refused: {type(e).__name__}")
            raise

    async def _targets(self, target: str, caller: str, action: str,
                       destructive: bool, confirm: bool) -> list[Device]:
        bulk = is_bulk(target, self.repo)
        devices = self._resolve_target(target, caller, action)
        selfs = await self._self_names(self.repo.list())
        if bulk:
            excluded = sorted(d.name for d in devices if d.name in selfs)
            devices = [d for d in devices if d.name not in selfs]
            idle = await self.idle_siblings(devices) if destructive else set()
            devices = [d for d in devices if d.name not in idle]
            if not devices:
                self._audit(caller, target, action, "refused: no eligible devices")
                why = ([f"excluded: {', '.join(excluded)}"] if excluded else []) + (
                    [f"not running: {', '.join(sorted(idle))}"] if idle else [])
                raise NoDevices(f"no eligible devices in '{target}'"
                                + (f" ({'; '.join(why)})" if why else ""))
            if destructive and not confirm:
                names = ", ".join(d.name for d in devices)
                msg = (f"{action} of '{target}' affects {len(devices)} device(s): {names}. "
                       f"Re-send with confirm=true to proceed.")
                if excluded:
                    msg += (f" Excluded because they run or host Wakeboard: "
                            f"{', '.join(excluded)} (name one explicitly to target it).")
                if idle:
                    msg += f" Skipped because their machine runs another system: {', '.join(sorted(idle))}."
                self._audit(caller, target, action, "refused: confirmation required")
                raise ConfirmationRequired(msg)
        else:
            d = devices[0]
            # Never set d.is_self here: d may be saved later (adopt_mac), and the
            # detected flag must not be persisted.
            if d.name in selfs:
                if destructive and not confirm:
                    self._audit(caller, target, action, "refused: self target needs confirm")
                    raise SelfTargetRefused(_self_warning(d.name))
        return devices

    async def idle_siblings(self, devices: list[Device]) -> set[str]:
        """Names of the systems that are not running on a dual-boot machine that is up."""
        machines = {d.machine for d in devices if d.machine}
        if not machines:
            return set()
        up = await answering(self.prober, [d for d in self.repo.list() if d.machine in machines])
        running = {d.machine for d in up}
        return {d.name for d in devices if d.machine in running} - {d.name for d in up}

    def _note_up(self, d: Device, up: bool) -> None:
        """Show the outcome of an action at once instead of after the next poll."""
        self.state[d.name] = up
        self.info_cache.drop(d.name)  # uptime and friends are from before
        self._info_gen[d.name] = self._info_gen.get(d.name, 0) + 1   # and so is a fetch under way
        self._info_failed.pop(d.name, None)

    def _single(self, target: str, caller: str, action: str) -> Device:
        d = self.repo.get(target)
        if d is None:
            if is_bulk(target, self.repo) or target.lower() == "all":
                self._audit(caller, target, action, "refused: single device required")
                raise InvalidRequest(f"{action} takes a single device name, not '{target}'")
            self._audit(caller, target, action, "refused: UnknownTarget")
            raise UnknownTarget(target)
        return d

    async def _run_each(self, devices: list[Device], caller: str, action: str, fn, done: dict) -> dict:
        async def one(d: Device) -> dict:
            try:
                out = await fn(d)
            except asyncio.CancelledError as e:
                # JobManager.cancel says who it was; a shutdown of Wakeboard says nothing
                self._audit(caller, d.name, action, f"{(e.args and e.args[0]) or 'interrupted'}: outcome unknown")
                raise
            except Exception as e:
                _log_failure(action, d.name, e)
                out = _fail_dict(_err(e))
            self._audit(caller, d.name, action, _summary(out))
            done[d.name] = out
            return out

        results = await asyncio.gather(*(one(d) for d in devices), return_exceptions=True)
        out: dict[str, dict] = {}
        for d, r in zip(devices, results):
            if isinstance(r, asyncio.CancelledError):
                raise r
            out[d.name] = r if isinstance(r, dict) else _fail_dict(_err(r))
        return out

    # -- read-only

    def _device_dict(self, d: Device, selfs: set[str], devices: list[Device]) -> dict:
        others = _siblings(d, devices)
        info = self.info_cache.get(d.name)
        if info is None and self.state.get(d.name):
            info = self.info_cache.last(d.name)   # a little old, and a new fetch may be under way
        return {
            "name": d.name, "host": d.host, "ssh_user": d.ssh_user, "ssh_port": d.ssh_port,
            "mac": d.mac, "broadcast": d.broadcast, "type": d.type, "groups": list(d.groups),
            "allow_run_command": d.allow_run_command, "shutdown_mode": d.shutdown_mode,
            "wol_method": d.wol_method,
            "machine": d.machine, "os_label": d.os_label, "boot_entry": d.boot_entry,
            "siblings": [s.name for s in others], "switchable": bool(others and d.boot_entry),
            "notes": d.notes, "bios_verified": d.bios_verified,
            "is_self": d.name in selfs, "host_key_ack": d.host_key_ack,
            "wake_test_result": d.wake_test_result, "wake_test_at": d.wake_test_at,
            "up": self.state.get(d.name),
            "info": asdict(info) if info else None,
        }

    async def list_devices(self) -> list[dict]:
        devices = self.repo.list()
        selfs = await self._self_names(devices)
        return [self._device_dict(d, selfs, devices) for d in devices]

    def refresh_info(self) -> list[asyncio.Task]:
        """Fetch new numbers, in the background, for every machine that is up and whose
        numbers are stale. The dashboard calls this on each refresh, so its cards keep their
        numbers without anyone opening each machine; nothing is fetched while no one looks.
        Returns the fetches it started."""
        now = self._clock()
        started = []
        for d in self.repo.list():
            if self.state.get(d.name) is not True or d.name in self._info_tasks:
                continue
            if self.info_cache.get(d.name) is not None:
                continue
            failed = self._info_failed.get(d.name)
            if failed is not None and now - failed < INFO_RETRY:
                continue
            t = asyncio.create_task(self._fetch_info(d, self._info_gen.get(d.name, 0)))
            self._info_tasks[d.name] = t
            t.add_done_callback(lambda _t, name=d.name: self._info_tasks.pop(name, None))
            started.append(t)
        return started

    async def _fetch_info(self, d: Device, gen: int) -> None:
        if self._info_sem is None:
            self._info_sem = asyncio.Semaphore(INFO_CONCURRENCY)
        async with self._info_sem:
            try:
                info = await asyncio.wait_for(self._collect_info(self.runner, d), INFO_TIMEOUT)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self._info_failed[d.name] = self._clock()
                log.info("background info for %s failed: %s", d.name, _err(e))
                return
        if self._info_gen.get(d.name, 0) != gen:
            return   # an action changed the machine meanwhile: these numbers are from before
        self._info_failed.pop(d.name, None)
        self.info_cache.put(d.name, info)

    async def device_status(self, target: str) -> dict:
        devices = resolve_targets(self.repo, target)

        async def one(d: Device) -> dict:
            try:
                up = bool(await self.prober.is_up(d))
            except asyncio.CancelledError:
                raise
            except Exception as e:
                _log_failure("probe", d.name, e)
                return {"status": "unreachable", "up": None, "info": None, "error": _err(e)}
            self.state[d.name] = up
            if not up:
                return {"status": "down", "up": False, "info": None, "error": None}
            info = self.info_cache.get(d.name)
            if info is None:
                try:
                    info = await self._collect_info(self.runner, d)
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    _log_failure("collect_info", d.name, e)
                    return {"status": "unreachable", "up": True, "info": None, "error": _err(e)}
                self.info_cache.put(d.name, info)
            return {"status": "up", "up": True, "info": asdict(info), "error": None}

        results = await asyncio.gather(*(one(d) for d in devices), return_exceptions=True)
        out = {}
        for d, r in zip(devices, results):
            if isinstance(r, asyncio.CancelledError):
                raise r
            out[d.name] = r if isinstance(r, dict) else {
                "status": "unreachable", "up": None, "info": None, "error": _err(r)}
        return out

    # -- actions
    #
    # Each action is a _plan_*: every check, refusal and attempt record, before anything
    # runs. Every plan runs as a job: start() returns the job, the public methods wait for
    # it. A caller that disconnects does not stop the action (a switch must not end halfway,
    # with the one-time boot entry set and the restart not sent); cancel_job() does.

    async def start(self, action: str, target: str, caller: str, **options) -> Job:
        """Validate now (raising exactly what the waiting method would raise), then run in
        the background. `options`: confirm, mode or preset, as that method takes them."""
        plan = self._PLANS.get(action)
        if plan is None:
            raise InvalidRequest(f"unknown action: {str(action)[:30]!r}")
        p = await plan(self, target, caller, **options)
        return self._start(p, p.run)

    def _start(self, p: Plan, run) -> Job:
        return self.jobs.start(p.kind, p.target, p.title, p.devices, run, p.done)

    async def _wait(self, p: Plan, progress: JobProgress | None = None) -> dict:
        async def run(job_progress: JobProgress) -> dict:
            def both(name: str, s: StageResult) -> None:
                job_progress(name, s)
                if progress is not None:
                    progress(name, s)
            return await p.run(both)
        return await self.jobs.wait(self._start(p, run).id)

    async def list_jobs(self) -> list[dict]:
        """Running and recent jobs, newest first."""
        keys = ("id", "kind", "target", "devices", "state", "elapsed_s", "error", "cancelled_by", "stages")
        return [{k: j[k] for k in keys} for j in self.jobs.list()]

    async def cancel_job(self, job_id: str, caller: str) -> dict:
        """Stop a running job, whoever started it, and return it. It is normally over by then;
        if it is still cleaning up its state is "running" and `cancelled_by` is set."""
        job = self.jobs.get(job_id)
        if job is None:
            self._audit(caller, job_id, "cancel", "refused: no such job")
            raise UnknownJob("no such job; it may have finished long ago, or Wakeboard was restarted")
        if job["state"] != RUNNING:
            self._audit(caller, job["target"], "cancel", f"refused: {job['kind']} already finished")
            raise JobFinished(f"this has already finished ({job['state']}), so there is nothing to cancel")
        first = job["cancelled_by"] is None
        task = self.jobs.cancel(job_id, caller)
        if first:   # best effort: a broken audit log must not keep an action running
            self._audit(caller, job["target"], "cancel", f"{job['kind']} targets={','.join(job['devices'])}")
        if task is not None:
            await asyncio.wait([task], timeout=CANCEL_WAIT)
        return self.jobs.get(job_id) or job

    async def wake(self, target: str, caller: str, progress: JobProgress | None = None) -> dict:
        return await self._wait(await self._plan_wake(target, caller), progress)

    async def _plan_wake(self, target: str, caller: str) -> Plan:
        devices = await self._targets(target, caller, "wake", destructive=False, confirm=False)
        everyone = self.repo.list()
        done: dict = {}

        async def run(progress: JobProgress | None = None) -> dict:
            async def fn(d: Device) -> dict:
                others = _siblings(d, everyone)
                if not d.mac and not others:
                    return _fail_dict("no MAC configured; run wake_check to discover one")
                res = await self.actions.wake(d, progress=_on(progress, d.name), siblings=others)
                if res.ok:
                    self._note_up(d, True)
                return _result_dict(res)
            return await self._run_each(devices, caller, "wake", fn, done)
        return Plan("wake", target, f"Wake {target}", [d.name for d in devices], run, done)

    async def shutdown(self, target: str, caller: str, mode: str | None = None,
                       confirm: bool = False, progress: JobProgress | None = None) -> dict:
        return await self._wait(await self._plan_shutdown(target, caller, mode, confirm), progress)

    async def _plan_shutdown(self, target: str, caller: str, mode: str | None = None,
                             confirm: bool = False) -> Plan:
        confirm = confirm is True  # JSON-ish "false", "0", 1 are NOT confirmation
        if mode is not None and mode not in VALID_SHUTDOWN_MODES:
            self._audit(caller, target, "shutdown", f"refused: invalid mode {mode!r}")
            raise InvalidRequest(f"invalid shutdown mode: {mode!r}")
        devices = await self._targets(target, caller, "shutdown", destructive=True, confirm=confirm)
        label = f"shutdown {mode}" if mode else "shutdown"
        self._audit_attempt(caller, target, label, confirm, devices)
        done: dict = {}

        async def run(progress: JobProgress | None = None) -> dict:
            async def fn(d: Device) -> dict:
                res = await self.actions.shutdown(d, mode=mode, progress=_on(progress, d.name))
                if res.ok:
                    self._note_up(d, False)
                return _result_dict(res)
            return await self._run_each(devices, caller, label, fn, done)
        return Plan("shutdown", target, f"Shut down {target}", [d.name for d in devices], run, done)

    async def reboot(self, target: str, caller: str, confirm: bool = False,
                     progress: JobProgress | None = None) -> dict:
        return await self._wait(await self._plan_reboot(target, caller, confirm), progress)

    async def _plan_reboot(self, target: str, caller: str, confirm: bool = False) -> Plan:
        confirm = confirm is True  # JSON-ish "false", "0", 1 are NOT confirmation
        devices = await self._targets(target, caller, "reboot", destructive=True, confirm=confirm)
        self._audit_attempt(caller, target, "reboot", confirm, devices)
        done: dict = {}

        async def run(progress: JobProgress | None = None) -> dict:
            async def fn(d: Device) -> dict:
                res = await self.actions.reboot(d, progress=_on(progress, d.name))
                if res.ok:
                    self._note_up(d, True)
                return _result_dict(res)
            return await self._run_each(devices, caller, "reboot", fn, done)
        return Plan("reboot", target, f"Reboot {target}", [d.name for d in devices], run, done)

    async def switch_os(self, target: str, caller: str, confirm: bool = False,
                        progress: JobProgress | None = None) -> dict:
        """Restart a dual-boot machine into the system that device `target` describes."""
        return await self._wait(await self._plan_switch_os(target, caller, confirm), progress)

    async def _plan_switch_os(self, target: str, caller: str, confirm: bool = False) -> Plan:
        confirm = confirm is True  # JSON-ish "false", "0", 1 are NOT confirmation
        d = self._single(target, caller, "switch_os")
        everyone = self.repo.list()
        others = _siblings(d, everyone)
        problem = (None if others and d.boot_entry else
                   f"no boot entry is configured for '{d.name}'" if others else
                   f"'{d.name}' is not part of a dual-boot machine (no other device has the same machine name)")
        if problem:
            self._audit(caller, d.name, "switch_os", f"refused: {problem}")
            raise InvalidRequest(problem)
        selfs = await self._self_names(everyone)
        if not confirm:
            up = await answering(self.prober, [d, *others])
            now = (f"It is already running {d.label}." if d in up else
                   f"It is running {up[0].label} ('{up[0].name}') now, which will be restarted: everything "
                   f"on it stops." if up else "It does not answer right now.")
            msg = f"switch_os starts {d.label} ('{d.name}') on machine '{d.machine}'. {now}"
            own = next((x.name for x in (d, *others) if x.name in selfs), None)
            if own is not None:
                self._audit(caller, d.name, "switch_os", "refused: self target needs confirm")
                raise SelfTargetRefused(f"{msg} {_self_warning(own)}")
            self._audit(caller, d.name, "switch_os", "refused: confirmation required")
            raise ConfirmationRequired(f"{msg} Re-send with confirm=true to proceed.")
        self._audit_attempt(caller, d.name, "switch_os", confirm, [d],
                            f"machine={d.machine} other systems={','.join(s.name for s in others)}")
        done: dict = {}

        async def run(progress: JobProgress | None = None) -> dict:
            async def fn(d: Device) -> dict:
                res = await self.actions.switch_os(d, others, progress=_on(progress, d.name))
                # After a failure only a look tells which system runs, if any.
                up = [d] if res.ok else await answering(self.prober, [d, *others])
                for x in (d, *others):
                    self._note_up(x, x in up)
                return _result_dict(res)
            return await self._run_each([d], caller, "switch_os", fn, done)
        return Plan("switch_os", d.name, f"Switch {d.machine} to {d.label}", [d.name], run, done)

    async def wake_check(self, target: str, caller: str) -> dict:
        return await self._wait(await self._plan_wake_check(target, caller))

    async def _plan_wake_check(self, target: str, caller: str) -> Plan:
        devices = await self._targets(target, caller, "wake_check", destructive=False, confirm=False)

        async def fn(d: Device) -> dict:
            try:
                rep = await self._wol_check(self.runner, d)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                _log_failure("wake_check", d.name, e)
                reach = isinstance(e, (ConnectFailed, HostKeyChanged, OSError, asyncio.TimeoutError))
                return {"ok": False, "status": "unreachable" if reach else "error", "report": None,
                        "ready": False, "mac_adopted": False, "stages": [], "error": _err(e)}
            with self.lock:  # re-read + set only mac, atomically w.r.t. other writers
                adopted = adopt_mac(self.repo, d, rep)
            ready = bool(rep.supported and "g" in rep.current_flags and rep.persistent)
            notes = "; ".join(rep.notes)
            detail = ("ready" if ready else "not ready") + (f" ({notes})" if notes else "")
            if adopted:
                detail += f"; adopted MAC {rep.mac}"
            return {"ok": True, "status": "checked", "report": asdict(rep), "ready": ready,
                    "mac_adopted": adopted, "stages": [asdict(StageResult("wol_check", True, detail))],
                    "error": None}
        done: dict = {}

        async def run(progress: JobProgress | None = None) -> dict:
            return await self._run_each(devices, caller, "wake_check", fn, done)
        return Plan("wake_check", target, f"Check Wake-on-LAN on {target}", [d.name for d in devices], run, done)

    async def enable_wol(self, target: str, caller: str, preset: str = "auto") -> dict:
        """Persistently enable Wake-on-LAN on one device over SSH (mutates the remote system)."""
        return await self._wait(await self._plan_enable_wol(target, caller, preset))

    async def _plan_enable_wol(self, target: str, caller: str, preset: str = "auto") -> Plan:
        d = self._single(target, caller, "enable_wol")
        if preset not in PRESETS:
            self._audit(caller, d.name, "enable_wol", f"refused: unknown preset {str(preset)[:30]!r}")
            raise InvalidRequest(f"unknown preset '{str(preset)[:30]}'; choose one of: {', '.join(PRESETS)}")
        self._audit_attempt(caller, d.name, "enable_wol", None, [d], detail=f"preset={preset}")

        async def run(progress: JobProgress | None = None) -> dict:
            try:
                res, mac = await self._enable_wol(self.runner, d, preset)
                out = _result_dict(res)
                if mac and not d.mac:
                    with self.lock:  # re-read + set only mac, atomically w.r.t. other writers
                        if adopt_mac(self.repo, d, WolReport(None, mac, False, "", None)):
                            out["stages"].append(asdict(StageResult("adopt", True, f"adopted MAC {mac}")))
            except asyncio.CancelledError:
                raise
            except Exception as e:
                _log_failure("enable_wol", d.name, e)
                out = _fail_dict(_err(e))
            self._audit(caller, d.name, "enable_wol", f"preset={preset} {_summary(out)}"[:_AUDIT_MAX])
            return {d.name: out}
        return Plan("enable_wol", d.name, f"Enable Wake-on-LAN on {d.name}", [d.name], run)

    async def wake_test(self, target: str, caller: str, progress: JobProgress | None = None) -> dict:
        """Shut down + wake one device and stamp the result (wolcheck audits outcomes)."""
        return await self._wait(await self._plan_wake_test(target, caller), progress)

    async def _plan_wake_test(self, target: str, caller: str) -> Plan:
        d = self._single(target, caller, "wake_test")
        selfs = await self._self_names(self.repo.list())
        dev = replace(d, is_self=d.is_self or d.name in selfs)
        if not dev.is_self:  # a self device is refused below without running anything
            self._audit_attempt(caller, d.name, "wake_test", None, [d])

        async def run(progress: JobProgress | None = None) -> dict:
            try:
                res = await self._wake_test(self.actions, self.repo, self.audit, dev, caller=caller,
                                            progress=_on(progress, d.name))
            except asyncio.CancelledError:
                raise
            except Exception as e:  # wolcheck already stamped + audited "error: ..."
                return {d.name: _fail_dict(_err(e))}
            out = _result_dict(res)
            if dev.is_self:
                self._audit(caller, d.name, "wake_test", f"refused: {_summary(out)}")
            elif res.ok:
                self._note_up(d, True)
            return {d.name: out}
        return Plan("wake_test", d.name, f"Wake test {d.name}", [d.name], run)

    _PLANS = {"wake": _plan_wake, "shutdown": _plan_shutdown, "reboot": _plan_reboot,
              "switch_os": _plan_switch_os, "wake_check": _plan_wake_check,
              "enable_wol": _plan_enable_wol, "wake_test": _plan_wake_test}

    async def run_command(self, target: str, cmd: str, caller: str) -> dict:
        d = self._single(target, caller, "run_command")
        shown = redact_cmd(cmd)
        selfs = await self._self_names(self.repo.list())
        if d.name in selfs:
            self._audit(caller, d.name, "run_command", f"refused: self device: {shown}")
            raise RunCommandDisabled(
                f"run_command is refused on '{d.name}': it is the machine Wakeboard runs on "
                f"(or hosts it)")
        if not d.allow_run_command:
            self._audit(caller, d.name, "run_command", f"refused: run_command disabled: {shown}")
            raise RunCommandDisabled(f"run_command is disabled for '{d.name}'")
        if not cmd or not cmd.strip() or len(cmd) > MAX_CMD:
            self._audit(caller, d.name, "run_command", "refused: invalid command")
            raise InvalidRequest(f"cmd must be 1..{MAX_CMD} characters")
        # Share Actions' per-device lock so a command never races a power action.
        get_lock = getattr(self.actions, "_lock", None)
        lock = get_lock(d) if callable(get_lock) else None
        if lock is not None and lock.locked():
            out = {"ok": False, "stdout": "", "stderr": "", "exit": None, "truncated": False,
                   "error": LOCKED}
            self._audit(caller, d.name, "run_command", f"fail: {LOCKED} | {shown}")
            return out
        self._audit_attempt(caller, d.name, "run_command", None, [d], shown)
        try:
            async with (lock if lock is not None else contextlib.nullcontext()):
                r = await self.runner.run(d, cmd, timeout=RUN_COMMAND_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            _log_failure("run_command", d.name, e)
            out = {"ok": False, "stdout": "", "stderr": "", "exit": None, "truncated": False,
                   "error": _err(e)}
            self._audit(caller, d.name, "run_command", f"fail: {out['error']} | {shown}")
            return out
        stdout, t1 = _truncate(r.stdout)
        stderr, t2 = _truncate(r.stderr)
        out = {"ok": r.exit == 0, "stdout": stdout, "stderr": stderr, "exit": r.exit,
               "truncated": t1 or t2, "error": None}
        self._audit(caller, d.name, "run_command",
                    f"{'ok' if r.exit == 0 else 'fail'}: exit {r.exit} | {shown}")
        return out

    # -- handoffs to Claude Code

    async def _sesctl(self, target: str, caller: str, action: str, command: str, name: str | None,
                      stdin: str | None = None, note: str = "") -> dict | list:
        """Run one fixed sesctl command. Only the checked name reaches the shell; text goes in on
        stdin and is never written to the audit log."""
        d = self._single(target, caller, action)
        if d.name in await self._self_names(self.repo.list()):
            self._audit(caller, d.name, action, "refused: self device")
            raise InvalidRequest(f"{action} is refused on '{d.name}': it is the machine Wakeboard runs on "
                                 f"(or hosts it)")
        if name is not None and not re.fullmatch(HANDOFF_NAME, name):
            self._audit(caller, d.name, action, "refused: invalid name")
            raise InvalidRequest("name must be 1-40 characters: a-z, 0-9 and '-', starting with a letter or digit")
        shown = f"{name or 'list'}{note}"
        self._audit_attempt(caller, d.name, action, None, [d], shown)
        try:
            r = await self.runner.run(d, f"{SESCTL} {command}" + (f" {name}" if name else ""),
                                      timeout=HANDOFF_TIMEOUT, stdin=stdin)
        except Exception as e:
            _log_failure(action, d.name, e)
            self._audit(caller, d.name, action, f"fail: {_err(e)} | {shown}")
            raise InvalidRequest(f"{action} on '{d.name}' failed: {_err(e)}") from None
        if r.exit != 0:
            why = r.stderr.strip()[-500:] or f"exit {r.exit}"
            if r.exit in (126, 127):
                why = f"sesctl is not installed for {d.ssh_user} on '{d.name}'"
            elif "usage: sesctl" in why:
                why = f"sesctl on '{d.name}' is too old for handoffs: update it"
            self._audit(caller, d.name, action, f"fail: {why[:200]} | {shown}")
            raise InvalidRequest(why)
        self._audit(caller, d.name, action, f"ok | {shown}")
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise InvalidRequest(f"sesctl on '{d.name}' sent an answer that could not be read") from None

    async def handoff(self, target: str, name: str, markdown: str, caller: str) -> dict:
        if not markdown.strip() or len(markdown) > MAX_HANDOFF:
            raise InvalidRequest(f"markdown must be 1..{MAX_HANDOFF} characters")
        return await self._sesctl(target, caller, "handoff", "handoff", name, markdown,
                                  f" ({len(markdown)} characters)")

    async def handoff_status(self, target: str, name: str | None, caller: str) -> dict | list:
        return await self._sesctl(target, caller, "handoff_status", "handoff-status", name)

    async def handoff_reply(self, target: str, name: str, message: str, caller: str) -> dict:
        if not message.strip():
            raise InvalidRequest("message is empty")
        return await self._sesctl(target, caller, "handoff_reply", "handoff-reply", name, message,
                                  f" ({len(message)} characters)")

    # -- host keys

    async def acknowledge_host_key(self, name: str, caller: str = "ui") -> None:
        """Accept a changed host key: forget the pin; the next successful connect
        re-pins it and clears host_key_ack (SshRunner on_repin -> host_key_ack_clearer)."""
        d = self.repo.get(name)
        if d is None:
            raise UnknownTarget(name)
        self.runner.acknowledge_host_key(d)
        d.host_key_ack = True
        self.repo.update(d)
        self._audit(caller, d.name, "acknowledge_host_key", "ok")
