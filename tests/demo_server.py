"""Development only: the real app with invented machines, to look at and click through the UI.

    python tests/demo_server.py [--port 8099] [--prefix /wakeboard] [--fast]

Binds to 127.0.0.1 and talks to nothing else: SSH, probes and magic packets are simulated
below, with delays so progress is visible. Log in with the password printed at start.
--prefix serves everything under that path the way a path-stripping proxy does: a URL that
forgot the prefix gets a 404.

The machines: `attic` never wakes up, and the first switch of `desk` back to Proxmox fails.
"""
import argparse
import asyncio
import base64
import os
import re
import tempfile
import time
from pathlib import Path

import uvicorn

from wakeboard import main
from wakeboard.actions import Actions
from wakeboard.config import Settings
from wakeboard.devices import Device
from wakeboard.ssh import ConnectFailed, RunResult
from wakeboard.status import Info, InfoCache

PASSWORD = "demo-password"
GUID = "{11111111-2222-3333-4444-555555555555}"

DEVICES = [
    Device("attic", "192.0.2.14", type="debian", mac="02:00:00:00:00:14", groups=["lab"]),
    Device("desk-pve", "192.0.2.10", type="proxmox", mac="02:00:00:00:00:10", machine="desk",
           os_label="Proxmox", boot_entry="proxmox", groups=["lab"]),
    Device("desk-win", "192.0.2.11", type="windows", ssh_user="admin", mac="02:00:00:00:00:10", machine="desk",
           os_label="Windows", boot_entry="Windows Boot Manager", groups=["lab"]),
    Device("gateway", "192.0.2.1", type="debian", is_self=True, mac="02:00:00:00:00:01"),
    Device("media", "192.0.2.12", type="ubuntu", mac="02:00:00:00:00:12", groups=["living-room"],
           notes="Plays films. Quiet after ten."),
    Device("nas", "192.0.2.13", type="linux", mac="02:00:00:00:00:13"),
    Device("sensor-box", "192.0.2.15", type="linux"),
]
UNKNOWN = "sensor-box"       # the poller never gets an answer about this one
FIRST_DOWN = {"attic", "nas", "desk-win"}


class World:
    """Which machine is on, and what it is about to become."""

    def __init__(self, speed: float):
        self.speed = speed
        self.up = {d.name for d in DEVICES} - FIRST_DOWN - {UNKNOWN}
        self.next_boot: str | None = None
        self.refused = False
        self.guests = [101, 102]

    def later(self, seconds: float, fn) -> None:
        asyncio.get_running_loop().call_later(seconds * self.speed, fn)

    def stop(self, name: str) -> None:
        self.later(4, lambda: self.up.discard(name))

    def restart(self, name: str) -> None:
        to, self.next_boot = self.next_boot or name, None
        if to == "desk-pve" and name == "desk-win" and not self.refused:
            self.refused, to = True, name
        self.stop(name)
        self.later(24, lambda: self.up.add(to))

    def wake(self, mac, broadcast=None, repeat=3) -> None:
        d = next((d for d in DEVICES if d.mac == mac), None)
        if d and d.name != "attic":
            self.later(9, lambda: self.up.add(d.name))


class FakeProber:
    def __init__(self, world):
        self.world = world

    async def is_up(self, d) -> bool:
        await asyncio.sleep(.2)
        return d.name in self.world.up

    ssh_up = is_up


class FakeRunner:
    def __init__(self, world):
        self.world = world

    def acknowledge_host_key(self, d) -> None:
        pass

    async def enroll_with_password(self, d, password, timeout=30) -> None:
        await asyncio.sleep(1.5)

    async def run(self, d, cmd, timeout=30) -> RunResult:
        w = self.world
        await asyncio.sleep(1.2 * w.speed)
        if d.name not in w.up:
            raise ConnectFailed(f"cannot connect to {d.host}: timed out")
        cmd = cmd.removeprefix("sudo -n ")
        m = re.search(r"-EncodedCommand (\S+)", cmd)
        if m:
            cmd = base64.b64decode(m[1]).decode("utf-16-le")
        if cmd in ("reboot", "shutdown /r /t 0"):
            w.restart(d.name)
        elif cmd in ("shutdown -h now", "shutdown /s /t 0"):
            w.stop(d.name)
        elif cmd.startswith("efibootmgr -n"):
            w.next_boot = "desk-win"
        elif cmd == "efibootmgr":
            nxt = "BootNext: 0002\n" if w.next_boot else ""
            return RunResult(f"{nxt}BootCurrent: 0001\nBoot0001* proxmox\nBoot0002* Windows Boot Manager\n", "", 0)
        elif "/set" in cmd:
            w.next_boot = "desk-pve"
        elif "bcdedit" in cmd:
            nxt = f"bootsequence            {GUID}\n" if w.next_boot else ""
            return RunResult(f"identifier              {GUID}\ndescription             proxmox\n{nxt}", "", 0)
        elif cmd == "qm list":
            rows = "".join(f" {i} guest-{i} running 2048 32.00 999\n" for i in w.guests)
            return RunResult(" VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID\n" + rows, "", 0)
        elif cmd.startswith("qm shutdown"):
            await asyncio.sleep(3 * w.speed)
            w.guests.clear()
        elif "ethtool" in cmd or cmd.startswith("sh -c"):
            return RunResult("\tSupports Wake-on: pumbg\n\tWake-on: g\n", "", 0)
        elif "ip " in cmd:
            return RunResult("", "no such command in the demo", 1)
        return RunResult("", "", 0)


async def fake_info(runner, d) -> Info:
    await asyncio.sleep(.8)
    if d.type == "windows":
        return Info(None, None, None, None, None, None, None, None, None, time.time(), hostname="DESK")
    pve = d.type == "proxmox"
    return Info(uptime_s=367200, load1=.42, mem_used_pct=31.4, disk_root_pct=58, cpu_temp_c=47.5,
                kernel="6.8.0-demo", pve_version="9.0" if pve else None, vms_running=2 if pve else None,
                cts_running=1 if pve else None, fetched_at=time.time())


class StripPrefix:
    """A path-stripping reverse proxy in front of the app."""

    def __init__(self, app, prefix: str):
        self.app, self.prefix = app, prefix

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"]
            if not (path + "/").startswith(self.prefix + "/"):
                await send({"type": "http.response.start", "status": 404, "headers": []})
                return await send({"type": "http.response.body", "body": b"outside the prefix"})
            path = path[len(self.prefix):] or "/"
            scope = dict(scope, path=path, raw_path=path.encode())
        await self.app(scope, receive, send)


def build(data: Path, prefix: str, speed: float):
    world = World(speed)
    main.SshRunner = lambda *a, **kw: FakeRunner(world)       # before create_app: nothing real is built
    Actions.poll_interval = 2.0
    os.environ["WAKEBOARD_PASSWORD"] = PASSWORD
    os.environ.pop("WAKEBOARD_BASE_PATH", None)
    cache = InfoCache(ttl=10**9)

    class FakePoller:
        async def run(self, repo, prober, state, interval):
            for d in DEVICES:
                if d.name in world.up:
                    cache.put(d.name, await fake_info(None, d))
            while True:
                for d in repo.list():
                    if d.name != UNKNOWN:
                        state[d.name] = d.name in world.up
                await asyncio.sleep(1)

    app = main.create_app(
        Settings(data_dir=data, wake_timeout=max(1, int(40 * speed)), shutdown_timeout=40, guest_timeout=20,
                 base_path=prefix),
        prober=FakeProber(world), poller=FakePoller(), actions_kw={"wol": world.wake}, info_cache=cache,
        collect_info=fake_info, local_ips=lambda: set(), resolve=lambda host: set())
    for d in DEVICES:
        app.state.repo.add(d)
    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--prefix", default="")
    ap.add_argument("--fast", action="store_true", help="simulate at a quarter of the delays")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="wakeboard-demo-") as tmp:
        application = build(Path(tmp), args.prefix.rstrip("/"), .25 if args.fast else 1.0)
        print(f"http://127.0.0.1:{args.port}{args.prefix.rstrip('/')}/  password: {PASSWORD}", flush=True)
        uvicorn.run(StripPrefix(application, args.prefix.rstrip("/")) if args.prefix else application,
                    host="127.0.0.1", port=args.port, log_level="warning", timeout_graceful_shutdown=2)
