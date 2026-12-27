"""JobManager: background runs, live stages, errors nobody awaits, cancellation, pruning."""
import asyncio

import pytest

from wakeboard.actions import StageResult
from wakeboard.jobs import JobManager, cancel_note


async def settle(jobs, job):
    for _ in range(200):
        if jobs.get(job.id)["state"] != "running":
            return jobs.get(job.id)
        await asyncio.sleep(0.005)
    raise AssertionError("job did not finish")


def start(jobs, run, name="a"):
    return jobs.start("wake", name, f"Wake {name}", [name], run)


async def test_stages_are_live_and_the_result_is_kept():
    now = [100.0]
    jobs, gate = JobManager(clock=lambda: 5.0, monotonic=lambda: now[0]), asyncio.Event()

    async def run(progress):
        progress("a", StageResult("find", True, "x"))
        await gate.wait()
        return {"a": {"ok": True, "stages": [], "error": None}}
    job = start(jobs, run)
    await asyncio.sleep(0.01)
    now[0] = 107.0
    d = jobs.get(job.id)
    assert d == {"id": job.id, "kind": "wake", "target": "a", "title": "Wake a", "devices": ["a"],
                 "state": "running", "error": None, "results": None, "started_at": 5.0, "finished_at": None,
                 "elapsed_s": 7.0, "cancelled_by": None,
                 "stages": [{"device": "a", "stage": "find", "ok": True, "detail": "x", "at": 5.0}]}
    gate.set()
    d = await settle(jobs, job)
    now[0] = 900.0
    assert d["state"] == "ok" and d["results"]["a"]["ok"] and d["finished_at"] == 5.0
    assert jobs.get(job.id)["elapsed_s"] == 7.0
    assert jobs.get("nope") is None


async def test_failed_results_and_unexpected_errors(caplog):
    jobs = JobManager()

    async def failed(progress):
        return {"a": {"ok": False, "error": None, "stages": [
                    {"stage": "restart", "ok": False, "detail": "refused"},
                    {"stage": "clear_entry", "ok": False, "detail": "later"}]},
                "b": {"ok": False, "stages": [], "error": "no MAC"}, "c": {"ok": True, "stages": []}}

    async def boom(progress):
        raise RuntimeError("secret detail")
    d = await settle(jobs, start(jobs, failed))
    assert d["state"] == "failed" and d["error"] == "a: refused; b: no MAC"
    d = await settle(jobs, start(jobs, boom))
    assert d["state"] == "failed" and "internal error" in d["error"] and "secret" not in d["error"]
    assert "secret detail" in caplog.text        # logged although nobody awaited it


async def test_close_cancels_lets_cleanup_run_and_marks_unstarted_jobs():
    jobs, cleaned = JobManager(), []

    async def run(progress):
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0.01)
            cleaned.append(1)
    a = start(jobs, run)
    await asyncio.sleep(0)
    b = start(jobs, run)            # cancelled before its first step
    await jobs.close()
    assert cleaned == [1]
    for j in (a, b):
        assert jobs.get(j.id)["state"] == "failed" and "interrupted" in jobs.get(j.id)["error"]
    await jobs.close()              # nothing left: returns at once


async def test_a_waiter_that_goes_away_does_not_stop_the_job():
    jobs, gate = JobManager(), asyncio.Event()

    async def run(progress):
        await gate.wait()
        return {"a": {"ok": True}}
    job = start(jobs, run)
    w = asyncio.create_task(jobs.wait(job.id))
    await asyncio.sleep(0)
    w.cancel()
    with pytest.raises(asyncio.CancelledError):
        await w
    assert jobs.get(job.id)["state"] == "running"
    gate.set()
    assert (await settle(jobs, job))["state"] == "ok"


async def test_only_finished_jobs_are_forgotten():
    jobs, gate = JobManager(keep=2), asyncio.Event()

    async def wait(progress):
        await gate.wait()
        return {}

    async def quick(progress):
        return {}
    old = start(jobs, wait, "old")
    done = [start(jobs, quick, f"q{i}") for i in range(4)]
    await asyncio.sleep(0.01)
    assert [j["target"] for j in jobs.list()] == ["q3", "old"]
    assert jobs.get(done[0].id) is None
    gate.set()
    await settle(jobs, old)


async def test_cancel_is_its_own_state_and_leaves_other_jobs_alone():
    jobs = JobManager()

    async def run(progress):
        progress("a", StageResult("magic_packet", True, "3 packets"))
        await asyncio.Event().wait()
    a, b = start(jobs, run), start(jobs, run, "b")
    waiting = asyncio.create_task(jobs.wait(a.id))
    await asyncio.sleep(0)
    assert jobs.cancel(a.id, "ui") is not None
    d = await settle(jobs, a)
    assert (d["state"], d["error"], d["cancelled_by"]) == ("cancelled", "cancelled by ui", "ui")
    assert d["results"]["a"]["cancelled"] and "may still start" in d["results"]["a"]["note"]
    assert await waiting == d["results"]                  # whoever waited gets an answer, not an exception
    assert jobs.cancel(a.id, "ui") is None and jobs.cancel("nope", "ui") is None
    assert jobs.get(b.id)["state"] == "running"
    await jobs.close()
    assert jobs.get(b.id)["state"] == "failed" and "interrupted" in jobs.get(b.id)["error"]


async def test_a_second_cancel_or_a_shutdown_does_not_stop_the_cleanup():
    jobs, gate, cleaned = JobManager(), asyncio.Event(), []

    async def run(progress):
        try:
            await asyncio.Event().wait()
        finally:
            await gate.wait()
            cleaned.append(1)
    job = start(jobs, run)
    await asyncio.sleep(0)
    jobs.cancel(job.id, "ui")
    await asyncio.sleep(0)
    assert jobs.cancel(job.id, "mcp") is not None
    d = jobs.get(job.id)
    assert (d["state"], d["cancelled_by"]) == ("running", "ui")
    closing = asyncio.create_task(jobs.close())
    await asyncio.sleep(0.01)
    gate.set()
    await closing
    assert cleaned == [1] and jobs.get(job.id)["state"] == "cancelled"


async def test_cancel_before_the_first_step():
    jobs = JobManager()

    async def run(progress):
        raise AssertionError("must not run")
    job = start(jobs, run)
    jobs.cancel(job.id, "ui")
    d = await settle(jobs, job)
    assert d["state"] == "cancelled" and d["results"]["a"]["note"] == "no wake signal was sent"


G, W = ("guests", "running: qm [101], pct -"), ("guest_wait", "all guests stopped")


@pytest.mark.parametrize("kind,stages,says", [
    ("shutdown", [], "nothing was sent"),
    ("shutdown", [("precheck", "")], "may already have been sent"),
    ("shutdown", [("precheck", ""), G], "some may be off"),
    ("shutdown", [("precheck", ""), G, W], "were stopped"),
    ("shutdown", [("precheck", ""), G, W, ("shutdown", "")], "will still turn off"),
    ("reboot", [("precheck", ""), ("reboot", "")], "will still restart"),
    ("reboot", [("precheck", ""), ("reboot", ""), ("down", "")], "will still restart"),
    ("wake_test", [("precheck", ""), ("shutdown", ""), ("down", "")], "wake it to get it back"),
    ("wake_test", [("precheck", ""), ("shutdown", ""), ("down", ""), ("magic_packet", "")], "may still start"),
    ("switch_os", [("find", "")], "was not restarted"),
    ("switch_os", [("find", ""), G], "some may be off"),
    ("switch_os", [("find", ""), ("clear_entry", "one-time boot entry cleared")], "boot entry cleared"),
    ("switch_os", [("find", ""), ("boot_entry", "")], "may already have been sent"),
    ("switch_os", [("find", ""), ("boot_entry", ""), ("restart", "")], "may still start the other"),
    ("wake_check", [], "nothing was changed"),
    ("enable_wol", [], "partly changed"),
])
def test_cancel_note_says_what_was_already_sent(kind, stages, says):
    assert says in cancel_note(kind, [{"stage": s, "ok": True, "detail": d} for s, d in stages])
