"""MCP server over a real Service + tmp sqlite, driven by the real MCP client
in-process (httpx2 ASGI transport -> FastAPI app -> /mcp). Fake actions/runner/prober."""
import asyncio
import contextlib
import json
import logging

import httpx2
import pytest
from fastapi import FastAPI
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from wakeboard.actions import StageResult
from wakeboard.audit import AuditLog
from wakeboard.auth import AuthStore
from wakeboard.config import Settings
from wakeboard.devices import Device, DeviceRepo
from wakeboard.mcp_server import build_mcp
from wakeboard.service import Service
from wakeboard.ssh import RunResult
from wakeboard.status import Info

from test_service import FakeActions, FakeProber, FakeRunner

INFO = Info(uptime_s=42, load1=0.1, mem_used_pct=5.0, disk_root_pct=7.0, cpu_temp_c=40.0,
            kernel="6.8", pve_version="8.2", vms_running=1, cts_running=0, fetched_at=1.0)

TOOLS = {"list_jobs", "cancel_job", "list_devices", "device_status", "wake", "shutdown", "reboot", "switch_os", "wake_check", "run_command",
         "handoff", "handoff_status", "handoff_reply"}
BASE = "http://wakeboard.lan:8080"
POINTER = f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource"'


@pytest.fixture
async def env(conn):
    repo = DeviceRepo(conn)
    repo.add(Device(name="pve1", host="10.0.0.1", type="proxmox", groups=["lab"], mac="aa:bb:cc:00:00:01"))
    repo.add(Device(name="pve2", host="10.0.0.2", groups=["lab"], mac="aa:bb:cc:00:00:02",
                    allow_run_command=True))
    repo.add(Device(name="pi", host="10.0.0.9", is_self=True))
    audit = AuditLog(conn)
    auth = AuthStore(conn)
    token = auth.rotate_token()
    actions, runner = FakeActions(), FakeRunner()

    async def collect(r, d):
        return INFO
    svc = Service(repo, audit, actions, runner, FakeProber(), {},
                  local_ips=lambda: {"127.0.0.1"}, resolve=lambda h: set(), collect_info=collect)
    app = FastAPI()
    mcp_app = build_mcp(svc, auth)
    from wakeboard.main import mount_mcp
    mount_mcp(app, mcp_app)
    async with running(mcp_app.session_manager.run()):
        yield {"app": app, "token": token, "actions": actions, "runner": runner,
               "audit": audit, "svc": svc}


@contextlib.asynccontextmanager
async def running(cm):
    """Enter an anyio-task-group context manager in ONE dedicated task, so a
    pytest-asyncio fixture's setup and teardown (different tasks) can host it."""
    started, stop = asyncio.Event(), asyncio.Event()

    async def host():
        async with cm:
            started.set()
            await stop.wait()
    task = asyncio.create_task(host())
    await asyncio.wait({task, asyncio.ensure_future(started.wait())},
                       return_when=asyncio.FIRST_COMPLETED)
    if task.done():
        task.result()
    try:
        yield
    finally:
        stop.set()
        await task


def _http(app, headers=None):
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE,
                              headers=headers or {})


@contextlib.asynccontextmanager
async def mcp_client(env, token=None):
    token = env["token"] if token is None else token
    async with _http(env["app"], {"Authorization": f"Bearer {token}"}) as http:
        async with Client(streamable_http_client(f"{BASE}/mcp", http_client=http)) as c:
            yield c


def text(result) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}}
ACCEPT = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


# ---- tests ---------------------------------------------------------------------

async def test_mcp_token_in_path(env):
    from wakeboard.main import mount_mcp
    app = FastAPI()
    mount_mcp(app, env["app"].state.mcp, "/wakeboard")
    async with _http(app) as http:
        for path in (f"/wakeboard/mcp/{env['token']}", f"/mcp/{env['token']}"):
            r = await http.post(path, json=INIT, headers=ACCEPT)
            assert r.status_code == 200, path
        bad = await http.post("/wakeboard/mcp/wrong", json=INIT, headers=ACCEPT)
        assert bad.status_code == 401 and bad.headers["www-authenticate"] == "Bearer"
        # a path token never overrides nothing: header-less /mcp is still 401
        assert (await http.post("/mcp", json=INIT, headers=ACCEPT)).status_code == 401


async def test_mcp_base_path_alias(env):
    from wakeboard.main import mount_mcp
    app = FastAPI()
    mount_mcp(app, env["app"].state.mcp, "wakeboard/")  # normalized to /wakeboard
    async with _http(app) as http:
        for path in ("/wakeboard/mcp", "/wakeboard/mcp/", "/mcp", "/mcp/"):
            r = await http.post(path, json=INIT, headers=ACCEPT)
            assert r.status_code == 401, path
            assert r.headers["www-authenticate"] == POINTER
        ok = await http.post("/wakeboard/mcp", json=INIT,
                             headers={**ACCEPT, "Authorization": f"Bearer {env['token']}"})
        assert ok.status_code == 200
        assert (await http.post("/other/mcp", json=INIT, headers=ACCEPT)).status_code == 404
    # /mcp still works in the unprefixed app, and the prefix is not served there.
    async with _http(env["app"]) as http:
        assert (await http.post("/wakeboard/mcp", json=INIT, headers=ACCEPT)).status_code == 404
    async with mcp_client(env) as c:
        assert {t.name for t in (await c.list_tools()).tools} == TOOLS


async def test_tools_listed(env):
    async with mcp_client(env) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert set(tools) == TOOLS
    sd = tools["shutdown"]
    assert sd.input_schema["properties"]["confirm"]["type"] == "boolean"
    assert set(sd.input_schema["required"]) == {"target"}
    assert set(tools["reboot"].input_schema["required"]) == {"target"}
    assert set(tools["run_command"].input_schema["required"]) == {"target", "cmd"}
    for name in ("shutdown", "reboot"):
        d = tools[name].description.lower()
        assert "confirm=true" in d and "ask" in d and "all" in d and "self" in d
    assert "allow" in tools["run_command"].description.lower()


async def test_mcp_rejects_missing_token(env):
    async with _http(env["app"]) as http:
        missing = await http.post("/mcp", json=INIT, headers=ACCEPT)
        wrong = await http.post("/mcp", json=INIT, headers={**ACCEPT, "Authorization": "Bearer nope"})
        basic = await http.post("/mcp", json=INIT,
                                headers={**ACCEPT, "Authorization": "Basic Zm9vOmJhcg=="})
        empty = await http.post("/mcp", json=INIT, headers={**ACCEPT, "Authorization": "Bearer "})
        get = await http.get("/mcp", headers={"Accept": "text/event-stream"})
        sub = await http.post("/mcp/", json=INIT, headers=ACCEPT)
    for r in (missing, wrong, basic, empty, get, sub):
        assert r.status_code == 401, r
        assert r.headers["www-authenticate"] == POINTER
        assert r.headers["content-type"].startswith("application/json")
        assert r.json() == missing.json() == {"detail": "unauthorized"}
        assert "mcp-session-id" not in r.headers
    # The real client with a bad token cannot even initialize.
    with pytest.raises(BaseException):
        async with mcp_client(env, token="wrong-token") as c:
            await c.list_tools()
    assert env["actions"].calls == [] and env["audit"].list() == []


async def test_mcp_valid_token_initializes(env):
    async with _http(env["app"]) as http:
        r = await http.post("/mcp", json=INIT,
                            headers={**ACCEPT, "Authorization": f"Bearer {env['token']}"})
    assert r.status_code == 200


async def test_shutdown_all_without_confirm_is_tool_error(env):
    async with mcp_client(env) as c:
        r = await c.call_tool("shutdown", {"target": "all"})
        assert r.is_error and "confirm=true" in text(r) and "pve1" in text(r)
        r = await c.call_tool("reboot", {"target": "lab", "confirm": False})
        assert r.is_error and "confirm=true" in text(r)
        r = await c.call_tool("reboot", {"target": "pi"})
        assert r.is_error and "WARNING" in text(r)
    assert env["actions"].calls == []


@pytest.mark.parametrize("bad", ["false", "true", "True", 1, "1", "yes"])
async def test_confirm_string_is_never_confirmation(env, bad):
    async with mcp_client(env) as c:
        r = await c.call_tool("shutdown", {"target": "all", "confirm": bad})
        assert r.is_error
        r = await c.call_tool("reboot", {"target": "all", "confirm": bad})
        assert r.is_error
    assert env["actions"].calls == []


async def test_confirm_reaches_service_unmodified(env, monkeypatch):
    seen = []
    real = env["svc"].shutdown

    async def spy(target, caller, mode=None, confirm=False):
        seen.append((target, caller, mode, confirm))
        return await real(target, caller, mode=mode, confirm=confirm)
    monkeypatch.setattr(env["svc"], "shutdown", spy)
    async with mcp_client(env) as c:
        r = await c.call_tool("shutdown", {"target": "all", "confirm": True, "mode": "plain"})
    assert not r.is_error, text(r)
    assert seen == [("all", "mcp", "plain", True)]
    assert seen[0][3] is True
    assert sorted(n for _, n, _ in env["actions"].calls) == ["pve1", "pve2"]  # pi (self) excluded
    body = json.loads(text(r))
    assert set(body) == {"pve1", "pve2"} and body["pve1"]["ok"] is True


async def test_shutdown_all_confirmed_and_caller_is_mcp(env):
    async with mcp_client(env) as c:
        r = await c.call_tool("reboot", {"target": "pve1"})
        assert not r.is_error
        r = await c.call_tool("wake", {"target": "lab"})
        assert not r.is_error
    callers = {row["caller"] for row in env["audit"].list()}
    assert callers == {"mcp"}


async def test_wake_unknown_target_tool_error(env):
    async with mcp_client(env) as c:
        r = await c.call_tool("wake", {"target": "nope"})
        assert r.is_error and "UnknownTarget" in text(r) and "nope" in text(r)
        r = await c.call_tool("device_status", {"target": "nope"})
        assert r.is_error and "UnknownTarget" in text(r)
    assert env["actions"].calls == []


async def test_run_command_disabled_tool_error(env):
    async with mcp_client(env) as c:
        r = await c.call_tool("run_command", {"target": "pve1", "cmd": "uptime"})
        assert r.is_error and "disabled" in text(r)
        r = await c.call_tool("run_command", {"target": "pi", "cmd": "uptime"})
        assert r.is_error and "refused" in text(r)
        r = await c.call_tool("run_command", {"target": "pve2", "cmd": "uptime"})
        assert not r.is_error and json.loads(text(r))["stdout"] == "hello\n"
    assert env["runner"].calls == [("pve2", "uptime")]


async def test_bad_mode_and_no_devices_are_tool_errors(env):
    async with mcp_client(env) as c:
        r = await c.call_tool("shutdown", {"target": "pve1", "mode": "explode"})
        assert r.is_error
        r = await c.call_tool("wake", {"target": "emptygroup"})
        assert r.is_error
    assert env["actions"].calls == []


async def test_audit_unavailable_is_tool_error(env):
    def boom(*a):
        raise RuntimeError("database is locked")
    env["audit"].record = boom
    async with mcp_client(env) as c:
        r = await c.call_tool("shutdown", {"target": "pve1"})
    assert r.is_error and "audit log unavailable" in text(r)
    assert env["actions"].calls == []


async def test_unexpected_error_is_generic(env, monkeypatch, caplog):
    async def boom(*a, **k):
        raise RuntimeError("secret-path /data/keys/id_ed25519 leaked")
    monkeypatch.setattr(env["svc"], "list_devices", boom)
    with caplog.at_level(logging.ERROR, logger="wakeboard.mcp_server"):
        async with mcp_client(env) as c:
            r = await c.call_tool("list_devices", {})
    assert r.is_error and text(r).endswith(": internal error")  # SDK prefixes the tool name
    assert "secret" not in text(r) and "Traceback" not in text(r)
    assert any("secret-path" in (rec.exc_text or str(rec.exc_info)) for rec in caplog.records)


async def test_read_tools_and_wake_check(env):
    async with mcp_client(env) as c:
        devs = json.loads(text(await c.call_tool("list_devices", {})))
        assert {d["name"] for d in devs} == {"pve1", "pve2", "pi"}
        st = json.loads(text(await c.call_tool("device_status", {"target": "pve1"})))
        assert st["pve1"]["status"] == "up"
        r = await c.call_tool("wake_check", {"target": "pve1"})
        assert not r.is_error  # per-device failure is a result, not a tool error


async def test_create_app_mounts_mcp_with_lifespan(tmp_path):
    from wakeboard import main

    class P:
        async def is_up(self, d):
            return False
    app = main.create_app(Settings(data_dir=tmp_path, poll_interval=3600), prober=P())
    token = app.state.auth.rotate_token()
    async with app.router.lifespan_context(app):
        async with _http(app) as http:
            r = await http.post("/mcp", json=INIT, headers=ACCEPT)
            assert r.status_code == 401
        async with _http(app, {"Authorization": f"Bearer {token}"}) as http:
            async with Client(streamable_http_client(f"{BASE}/mcp", http_client=http)) as c:
                assert {t.name for t in (await c.list_tools()).tools} == TOOLS


async def test_switch_os_tool(env):
    for name, label in (("lin", "Example Linux"), ("win", "Windows")):
        env["svc"].repo.add(Device(name=name, host="192.0.2.1" if name == "lin" else "192.0.2.2",
                                   machine="desk", os_label=label, boot_entry=f"example {name}"))
    async with mcp_client(env) as c:
        r = await c.call_tool("switch_os", {"target": "win"})
        assert r.is_error and "confirm=true" in text(r) and "Windows" in text(r)
        r = await c.call_tool("switch_os", {"target": "win", "confirm": "true"})
        assert r.is_error and env["actions"].calls == []
        r = await c.call_tool("switch_os", {"target": "win", "confirm": True})
        assert not r.is_error and json.loads(text(r))["win"]["ok"] is True
        tool = next(t for t in (await c.list_tools()).tools if t.name == "switch_os")
        assert "never set confirm=true on your own" in tool.description
    assert env["actions"].calls == [("switch_os", "win", {"siblings": ["lin"]})]


async def test_handoff_tools(env):
    runner = env["runner"]
    runner.result = RunResult('{"name": "esp32-mic", "started": true}', "", 0)
    brief = "# Brief\n'; rm -rf ~ #\n$(reboot)\n"
    async with mcp_client(env) as c:
        # pve1 has run_command off: handoff needs only sesctl on the device
        r = await c.call_tool("handoff", {"target": "pve1", "name": "esp32-mic", "markdown": brief})
        assert not r.is_error and json.loads(text(r))["started"] is True
        assert runner.calls[-1] == ("pve1", "~/.local/share/sesctl/bin/sesctl handoff esp32-mic")
        assert runner.stdin == brief                       # the text never reaches the command line
        await c.call_tool("handoff_status", {"target": "pve1"})
        assert runner.calls[-1][1].endswith("sesctl handoff-status")
        await c.call_tool("handoff_reply", {"target": "pve1", "name": "esp32-mic", "message": "use Wi-Fi"})
        assert runner.calls[-1][1].endswith("sesctl handoff-reply esp32-mic") and runner.stdin == "use Wi-Fi"
        n = len(runner.calls)
        for bad in ({"name": "a;reboot"}, {"name": "../x"}, {"name": "A"}, {"name": "x\n"}, {"target": "pi"},
                    {"target": "all"}, {"target": "nope"}, {"markdown": " "}, {"markdown": "x" * 60_001}):
            r = await c.call_tool("handoff", {"target": "pve1", "name": "ok", "markdown": "x", **bad})
            assert r.is_error, bad
        assert len(runner.calls) == n
        for res, want in ((RunResult("", "bash: no such file", 127), "not installed"),
                          (RunResult("", "usage: sesctl status|...", 2), "too old"),
                          (RunResult("", "sesctl: Claude is showing a permission question", 1), "permission question")):
            runner.result = res
            r = await c.call_tool("handoff", {"target": "pve1", "name": "ok", "markdown": "x"})
            assert r.is_error and want in text(r)
    log = json.dumps(env["audit"].list())
    assert "esp32-mic (" in log and "rm -rf" not in log and "use Wi-Fi" not in log


async def test_wake_over_mcp_is_a_job_that_can_be_cancelled(env):
    async def slow(device, progress=None, siblings=()):
        progress(StageResult("magic_packet", True, "3 packets"))
        await asyncio.Event().wait()
    env["actions"].wake = slow
    async with mcp_client(env) as c:
        waiting = asyncio.create_task(c.call_tool("wake", {"target": "pve1"}))
        for _ in range(400):
            if env["svc"].jobs.list() and env["svc"].jobs.list()[0]["stages"]:
                break
            await asyncio.sleep(0.005)
        job = json.loads(text(await c.call_tool("list_jobs", {})))[0]
        assert (job["state"], job["kind"], job["target"]) == ("running", "wake", "pve1")
        out = json.loads(text(await c.call_tool("cancel_job", {"job_id": job["id"]})))
        assert out["state"] == "cancelled" and out["cancelled_by"] == "mcp"
        res = json.loads(text(await waiting))["pve1"]       # the caller that waited gets an answer
        assert res["ok"] is False and "may still start" in res["error"]
        for bad in (job["id"], "nope"):
            r = await c.call_tool("cancel_job", {"job_id": bad})
            assert r.is_error and ("already finished" in text(r) or "no such job" in text(r))
