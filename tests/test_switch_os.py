"""Actions.switch_os against a simulated dual-boot machine. No network, no real sleeping."""
import asyncio

import pytest

from wakeboard.actions import LOCKED, Actions
from wakeboard.config import Settings
from wakeboard.devices import Device
from wakeboard.ssh import ConnectFailed, RunResult

from test_actions import FakeClock
from test_bootswitch import BCD, EFI, GUID_A, decode


def lin(**kw):
    return Device(**{"name": "desk-linux", "host": "192.0.2.1", "machine": "desk", "os_label": "Example Linux",
                     "boot_entry": "example os", "mac": "02:00:00:00:00:01", **kw})


def win(**kw):
    return Device(**{"name": "desk-win", "host": "192.0.2.2", "machine": "desk", "os_label": "Windows",
                     "type": "windows", "ssh_user": "admin", "boot_entry": "Example Windows",
                     "mac": "02:00:00:00:00:01", **kw})


class Machine:
    """One computer, two systems. A restart takes `down_for` seconds, then the one-time entry
    (consumed by the firmware) or `default` starts."""

    def __init__(self, clock, running="desk-linux", default="desk-linux"):
        self.clock, self.running, self.default = clock, running, default
        self.next = None                 # one-time entry: name of the system it starts
        self.up_at = None
        self.down_for = 60.0
        self.flap = ()                   # (from, to) seconds after the restart: old system still answers
        self.cmds: list[str] = []
        self.override: dict = {}         # command -> RunResult | Exception | callable
        self.restarted_at = None
        self.old = None
        self.ignore_set = self.ignore_restart = False

    # prober
    def _tick(self):
        if self.up_at is not None and self.clock() >= self.up_at:
            self.running, self.next, self.up_at = self.next or self.default, None, None

    async def ssh_up(self, d):
        self._tick()
        if self.restarted_at is not None and d.name == self.old and self.flap:
            if self.flap[0] <= self.clock() - self.restarted_at < self.flap[1]:
                return True
        return d.name == self.running

    async def is_up(self, d):
        raise AssertionError("a switch must not use ping")

    # runner
    async def run(self, d, cmd, timeout=30):
        cmd = decode(cmd)
        self.cmds.append(cmd)
        o = self.override.get(cmd)
        o = o() if callable(o) else o
        if asyncio.iscoroutine(o):
            o = await o
        if isinstance(o, BaseException):
            raise o
        if o is not None:
            return o
        if d.name != self.running:
            raise ConnectFailed("no route")
        out = ""
        if cmd.startswith("efibootmgr -n ") and not self.ignore_set:
            self.next = {"0000": "desk-linux", "0001": "desk-win"}[cmd.split()[-1]]
        elif cmd.startswith("bcdedit /set ") and not self.ignore_set:
            self.next = "desk-linux"
        elif cmd in ("efibootmgr -N", "bcdedit /deletevalue '{fwbootmgr}' bootsequence"):
            self.next = None
        elif cmd == "efibootmgr":
            out = ("BootNext: 0001\n" if self.next else "") + EFI
        elif cmd == "bcdedit /enum firmware":
            out = BCD
        elif cmd == "bcdedit /enum '{fwbootmgr}'":
            out = f"bootsequence            {GUID_A}\r\n" if self.next else "timeout   1\r\n"
        elif cmd in ("reboot", "shutdown /r /t 0"):
            if not self.ignore_restart:
                self.old, self.running = self.running, None
                self.restarted_at, self.up_at = self.clock(), self.clock() + self.down_for
        elif cmd in ("qm list", "pct list"):
            out = ""
        else:
            return RunResult("", f"unknown command {cmd}", 127)
        return RunResult(out, "", 0)


@pytest.fixture
def clock():
    return FakeClock()


def mk(m, clock, tmp_path, **kw):
    return Actions(m, m, Settings(data_dir=tmp_path, shutdown_timeout=60), sleep=clock.sleep, clock=clock, **kw)


def stages(r):
    return [(s.stage, s.ok) for s in r.stages]


def detail(r, stage):
    return next(s.detail for s in r.stages if s.stage == stage)


GOOD = [("find", True), ("boot_entry", True), ("restart", True), ("leave", True), ("arrive", True)]


async def test_linux_to_windows(clock, tmp_path):
    m, live = Machine(clock), []
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()], progress=live.append)
    assert r.ok and stages(r) == GOOD and live == r.stages
    assert m.cmds == ["efibootmgr", "efibootmgr -n 0001", "efibootmgr", "reboot"]
    assert m.running == "desk-win" and 60 <= clock.t < 70


async def test_windows_to_linux(clock, tmp_path):
    m = Machine(clock, running="desk-win", default="desk-win")
    r = await mk(m, clock, tmp_path).switch_os(lin(), [win()])
    assert r.ok and stages(r) == GOOD and m.running == "desk-linux"
    assert m.cmds[-1] == "shutdown /r /t 0"


async def test_already_running_and_off_run_nothing(clock, tmp_path):
    m = Machine(clock)
    a = mk(m, clock, tmp_path)
    r = await a.switch_os(lin(), [win(), lin()])
    assert r.ok and stages(r) == [("find", True)] and detail(r, "find") == "already running"
    m.running = None
    r = await a.switch_os(win(), [lin()])
    assert not r.ok and detail(r, "find") == "machine is off; wake it first"
    assert m.cmds == []


async def test_two_answering_systems_are_refused(clock, tmp_path):
    m = Machine(clock)

    async def both(d):
        return True
    m.ssh_up = both
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert not r.ok and stages(r) == [("find", False)] and "own address" in detail(r, "find")
    assert m.cmds == []


async def test_non_root_source_uses_sudo_and_reports_a_missing_grant(clock, tmp_path):
    m = Machine(clock)
    m.override["sudo -n efibootmgr"] = RunResult("", "sudo: a password is required", 1)
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin(ssh_user="user")])
    assert stages(r) == [("find", True), ("boot_entry", False)] and "NOPASSWD" in detail(r, "boot_entry")
    assert m.cmds == ["sudo -n efibootmgr"]


async def test_graceful_proxmox_source_stops_guests_first(clock, tmp_path):
    m = Machine(clock)
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin(type="proxmox")])
    assert r.ok and [s for s, _ in stages(r)][:3] == ["find", "guests", "boot_entry"]
    assert m.cmds.index("qm list") < m.cmds.index("efibootmgr -n 0001")
    m2 = Machine(clock)
    r = await mk(m2, clock, tmp_path).switch_os(win(), [lin(type="proxmox", shutdown_mode="plain")])
    assert r.ok and "qm list" not in m2.cmds


async def test_unknown_entry_fails_before_guests_are_touched(clock, tmp_path):
    m = Machine(clock)
    r = await mk(m, clock, tmp_path).switch_os(win(boot_entry="typo"), [lin(type="proxmox")])
    assert stages(r) == [("find", True), ("boot_entry", False)] and "typo" in detail(r, "boot_entry")
    assert m.cmds == ["efibootmgr"]


async def test_guest_failure_stops_the_switch_before_the_entry_is_set(clock, tmp_path):
    m = Machine(clock)
    m.override["qm list"] = RunResult("", "cluster not ready", 1)
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin(type="proxmox")])
    assert stages(r) == [("find", True), ("guests", False)]
    assert m.cmds == ["efibootmgr", "qm list"]


@pytest.mark.parametrize("src,dst,clear,restart", [
    ("desk-linux", win, "efibootmgr -N", "reboot"),
    ("desk-win", lin, "bcdedit /deletevalue '{fwbootmgr}' bootsequence", "shutdown /r /t 0")])
async def test_never_restarts_without_a_verified_entry(clock, tmp_path, src, dst, clear, restart):
    m = Machine(clock, running=src)
    m.ignore_set = True
    r = await mk(m, clock, tmp_path).switch_os(dst(), [lin(), win()])
    assert stages(r) == [("find", True), ("boot_entry", False), ("clear_entry", True)]
    assert restart not in m.cmds and m.cmds[-1] == clear


@pytest.mark.parametrize("failure", [ConnectFailed("refused"), RunResult("", "not permitted", 1),
                                     RuntimeError("bug")])
async def test_undelivered_restart_clears_the_entry(clock, tmp_path, failure):
    m = Machine(clock)
    m.override["reboot"] = failure
    a = mk(m, clock, tmp_path)
    if isinstance(failure, RuntimeError):
        with pytest.raises(RuntimeError):
            await a.switch_os(win(), [lin()])
    else:
        r = await a.switch_os(win(), [lin()])
        assert stages(r)[-2:] == [("restart", False), ("clear_entry", True)] and not r.ok
    assert m.cmds[-1] == "efibootmgr -N" and m.next is None
    assert not a._lock(lin()).locked() and not a._lock(win()).locked()


async def test_failed_clear_is_reported(clock, tmp_path):
    m = Machine(clock)
    m.override["reboot"] = m.override["efibootmgr -N"] = ConnectFailed("refused")
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert stages(r)[-1] == ("clear_entry", False) and "may start Windows" in r.stages[-1].detail


async def test_restart_that_never_happens_clears_the_entry(clock, tmp_path):
    m = Machine(clock)
    m.ignore_restart = True
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert stages(r)[-2:] == [("leave", False), ("clear_entry", True)] and m.next is None


async def test_connection_drop_counts_as_delivered(clock, tmp_path):
    m = Machine(clock)

    def drop():
        m.old, m.running, m.restarted_at, m.up_at = m.running, None, clock(), clock() + 60
        return ConnectionResetError("gone")
    m.override["reboot"] = drop
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert r.ok and "efibootmgr -N" not in m.cmds


async def test_old_system_coming_back_fails(clock, tmp_path):
    m = Machine(clock, default="desk-linux")
    m.ssh_up_real = m.ssh_up

    async def ssh_up(d):
        m.next = None if m.restarted_at is not None else m.next     # the firmware ignored the entry
        return await m.ssh_up_real(d)
    m.ssh_up = ssh_up
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert stages(r)[-1] == ("arrive", False)
    assert detail(r, "arrive") == "came back in Example Linux instead" and clock.t < 80


async def test_old_system_answering_while_it_shuts_down_is_not_a_return(clock, tmp_path):
    m = Machine(clock)
    m.flap = (4, 14)        # silent for two probes, then answers again for 10 s
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert r.ok and stages(r) == GOOD


async def test_nothing_coming_back_times_out(clock, tmp_path):
    m = Machine(clock)
    m.down_for = 10_000
    r = await mk(m, clock, tmp_path).switch_os(win(), [lin()])
    assert stages(r)[-1] == ("arrive", False) and "neither system answered" in detail(r, "arrive")


# ---- locks and cancellation --------------------------------------------------------

async def _hang():
    await asyncio.Event().wait()


async def test_switch_holds_every_lock_and_releases_them(clock, tmp_path):
    m = Machine(clock)
    m.override["reboot"] = _hang
    a = mk(m, clock, tmp_path)
    t = asyncio.create_task(a.switch_os(win(), [lin()]))
    while "reboot" not in m.cmds:
        await asyncio.sleep(0)
    for coro in (a.wake(win()), a.shutdown(lin()), a.reboot(win()), a.switch_os(lin(), [win()])):
        r = await coro
        assert [(s.stage, s.detail) for s in r.stages] == [("lock", LOCKED)]
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert not a._lock(lin()).locked() and not a._lock(win()).locked()
    assert "efibootmgr -N" not in m.cmds       # perhaps delivered: leave the entry alone


async def test_switch_refused_while_a_sibling_is_busy_takes_no_lock(clock, tmp_path):
    m = Machine(clock)
    a = mk(m, clock, tmp_path)
    async with a._lock(lin()):
        r = await a.switch_os(win(), [lin()])
        assert stages(r) == [("lock", False)] and m.cmds == []
        assert not a._lock(win()).locked()


async def test_cancel_after_setting_the_entry_clears_it(clock, tmp_path):
    m = Machine(clock)
    calls = []

    def second_listing_hangs():
        calls.append(1)
        return _hang() if len(calls) == 2 else None
    m.override["efibootmgr"] = second_listing_hangs
    a = mk(m, clock, tmp_path)
    t = asyncio.create_task(a.switch_os(win(), [lin()]))
    while len(calls) < 2:
        await asyncio.sleep(0)
    assert m.next == "desk-win"
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert m.next is None and "reboot" not in m.cmds and not a._lock(win()).locked()


# ---- wake of a dual-boot machine ------------------------------------------------------

async def test_wake_is_refused_while_a_sibling_runs(clock, tmp_path):
    m, sent = Machine(clock), []
    a = mk(m, clock, tmp_path, wol=lambda *x, **k: sent.append(x))
    r = await a.wake(win(), siblings=[lin()])
    assert stages(r) == [("sibling", False)] and sent == []
    assert detail(r, "sibling") == "machine is running Example Linux; switch instead"


async def test_wake_that_starts_the_sibling_ends_early(clock, tmp_path):
    m, sent = Machine(clock, running=None), []
    m.is_up = m.ssh_up
    a = mk(m, clock, tmp_path, wol=lambda *x, **k: (sent.append(x), setattr(m, "up_at", clock() + 30)))
    r = await a.wake(win(), siblings=[lin()])
    assert len(sent) == 1 and not r.ok and clock.t < 60
    assert "started Example Linux instead" in detail(r, "ping")
