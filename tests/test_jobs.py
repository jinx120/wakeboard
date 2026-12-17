"""JobManager: background runs, live stages, errors nobody awaits, cancellation, pruning."""
import asyncio

import pytest

from wakeboard.actions import StageResult
from wakeboard.jobs import JobManager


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
                 "elapsed_s": 7.0,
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
