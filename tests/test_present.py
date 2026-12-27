"""What the popup and the cards say."""
import pytest

from wakeboard.web import present


def dev(name, **kw):
    return {"name": name, "host": "192.0.2.1", "type": "linux", "mac": "aa:bb:cc:00:00:01", "machine": "",
            "os_label": "", "boot_entry": "", "siblings": [], "switchable": False, "shutdown_mode": "plain",
            "is_self": False, "up": True, "info": None, "groups": [], **kw}


def pair(up="pve", **win):
    return [dev("pve", type="proxmox", shutdown_mode="graceful-proxmox", machine="desk", os_label="Proxmox",
                siblings=["win"], switchable=True, up=up == "pve"),
            dev("win", type="windows", machine="desk", os_label="Windows", siblings=["pve"], switchable=True,
                up=up == "win", **win)]


def job(kind, target, stages=(), state="running", devices=None, results=None, error=None, **kw):
    stages = [{"device": target, "stage": s, "ok": ok, "detail": d, "at": 0} for s, ok, d in stages]
    if state != "running" and results is None:
        results = {target: {"ok": state == "ok", "stages": stages, "error": error}}
    return {"id": "j1", "kind": kind, "target": target, "title": "t", "devices": devices or [target],
            "state": state, "stages": stages, "error": error, "results": results, "started_at": 0,
            "finished_at": None if state == "running" else 100, "elapsed_s": 5, **kw}


def states(view):
    return [(s["text"], s["state"]) for s in view["parts"][0]["steps"]]


def test_switch_says_what_is_happening_now():
    v = present.job_view(job("switch_os", "win"), pair())
    assert v["title"] == "Switching desk to Windows" and v["typical_s"] == 70
    assert states(v)[0] == ("Find the running system", "now") and len(states(v)) == 6
    stages = [("find", True, "running Proxmox"), ("guests", True, "running: qm [101], pct -")]
    v = present.job_view(job("switch_os", "win", stages), pair())
    assert v["now"] == "Stopping virtual machines and containers"
    stages += [("guest_wait", True, "all guests stopped"), ("boot_entry", True, ""), ("restart", True, ""),
               ("leave", True, "")]
    v = present.job_view(job("switch_os", "win", stages), pair())
    assert v["now"] == "Waiting for Windows to start" and [s for _, s in states(v)] == ["done"] * 5 + ["now"]
    v = present.job_view(job("switch_os", "win", [*stages, ("arrive", True, "")], "ok"), pair("win"))
    assert (v["state"], v["title"], v["retry"]) == ("ok", "desk is running Windows", None)


def test_switch_from_windows_has_no_guest_step():
    v = present.job_view(job("switch_os", "pve"), pair("win"))
    assert not any("virtual" in t for t, _ in states(v))


def test_failed_switch_explains_and_asks_again_before_a_retry():
    stages = [("find", True, ""), ("boot_entry", True, ""), ("restart", False, "command not delivered"),
              ("clear_entry", True, "one-time boot entry cleared")]
    v = present.job_view(job("switch_os", "win", stages, "failed"), pair())
    assert v["title"] == "desk did not switch to Windows" and v["now"] == "Command not delivered."
    assert states(v)[-2:] == [("Restart desk", "failed"), ("Undo the choice of system", "done")]
    assert v["retry"]["ask"] is True and v["retry"]["action"] == "switch-os"
    assert not v["retry"]["post"].startswith("/")


def test_lock_and_errors_without_stages():
    r = {"win": {"ok": False, "error": None, "stages": [{"stage": "lock", "ok": False, "detail": "action in progress"}]}}
    v = present.job_view(job("switch_os", "win", (), "failed", results=r), pair())
    assert v["now"] == "Another action is already running on this machine." and states(v) == []
    v = present.job_view(job("wake", "gone", (), "failed", results={}, error="interrupted"), [])
    assert v["state"] == "failed" and v["now"] == "Interrupted." and v["title"] == "gone did not wake"


def test_wake_that_started_the_other_system_is_not_a_failure():
    stages = [("magic_packet", True, ""), ("ping", False, "machine started Windows instead; switch to Proxmox from there")]
    v = present.job_view(job("wake", "pve", stages, "failed"), pair("win"))
    assert (v["state"], v["title"]) == ("ok", "desk is on, running Windows")


def test_bulk_wake_counts_a_dual_boot_machine_once():
    res = {"pve": {"ok": True, "error": None, "stages": []},
           "win": {"ok": False, "error": None,
                   "stages": [{"stage": "sibling", "ok": False, "detail": "machine is running Proxmox; switch instead"}]},
           "nas": {"ok": False, "error": "no MAC configured; run wake_check to discover one", "stages": []}}
    v = present.job_view(job("wake", "all", (), "failed", ["nas", "pve", "win"], res), [dev("nas"), *pair()])
    assert v["title"] == "1 of 2 machines did not wake" and [p["title"] for p in v["parts"]] == ["nas", "desk"]
    assert v["retry"] == {"action": "wake", "target": "all", "ask": False, "post": "bulk/wake", "fields": {"target": "all"}}


def test_bulk_shutdown_of_a_machine_that_is_off_is_fine():
    bad = {"stage": "precheck", "ok": False, "detail": "already down"}
    res = {"a": {"ok": True, "error": None, "stages": []}, "b": {"ok": False, "error": None, "stages": [bad]}}
    v = present.job_view(job("shutdown", "all", (), "failed", ["a", "b"], res), [dev("a"), dev("b")])
    assert v["state"] == "ok" and v["parts"][1]["now"] == "It was already off"


def test_typical_time_comes_from_earlier_runs():
    old = [job("shutdown", "a", state="ok", elapsed_s=s) for s in (20, 30, 90)]
    assert present.job_view(job("shutdown", "a"), [dev("a")], old)["typical_s"] == 30
    assert present.job_view(job("shutdown", "b"), [dev("b")], old)["typical_s"] is None


def test_asks():
    a = present.ask_device("switch-os", pair()[1], pair())
    assert a["yes"] == "Restart into Windows" and "any running VMs and containers" in a["body"][0]
    off = pair(None)
    a = present.ask_device("switch-os", off[1], off)
    assert a["title"] == "desk is off" and a["post"] == "devices/win/wake" and a["warn"] is None
    selfish = pair(is_self=True)
    assert present.ask_device("switch-os", selfish[0], selfish)["warn"]      # a sibling counts
    a = present.ask_device("shutdown", dev("a", mac=None), [dev("a", mac=None)])
    assert "cannot wake it again" in a["body"][0]
    a = present.ask_bulk("shutdown", "x", [], [dev("pi")], [])
    assert a["yes"] == "" and a["title"] == "Nothing to do"


@pytest.mark.parametrize("up,state,status,on", [("pve", "up", "Running Proxmox", 0), ("win", "up", "Running Windows", 1),
                                                (None, "down", "Off", None)])
def test_dual_boot_card(up, state, status, on):
    [c] = present.cards(pair(up), [], 0)
    assert (c["title"], c["state"], c["status"], c["on_index"]) == ("desk", state, status, on)
    assert c["wake"]["name"] == "pve"                    # not Windows: the usual firmware default


def test_card_follows_its_job():
    [c] = present.cards(pair(), [job("switch_os", "win")], 0)
    assert c["state"] == "busy" and c["status"] == "Switching to Windows" and c["on_index"] == 1 and c["moving"]
    failed = job("switch_os", "win", [("find", False, "machine is off; wake it first")], "failed")
    [c] = present.cards(pair(), [failed], 150)
    assert c["job"]["state"] == "failed" and c["job"]["text"] == "desk did not switch to Windows"
    [c] = present.cards(pair(), [failed], 100 + present.FAILURE_SHOWN)
    assert c["job"] is None


def test_card_when_both_systems_answer_or_one_cannot_be_started():
    two = pair()
    two[1]["up"] = True
    [c] = present.cards(two, [], 0)
    assert c["active"] is None and "its own address" in c["note"]
    one = pair()
    one[1]["switchable"] = False
    [c] = present.cards(one, [], 0)
    assert c["note"] == "Add a boot entry for Windows to switch to it."


def test_cancelling_and_cancelled():
    j = job("wake", "nas", [("magic_packet", True, "3 packets")], cancelled_by="ui")
    v = present.job_view(j, [dev("nas", up=False)])
    assert v["cancelling"] and (v["state"], v["now"]) == ("running", "Cancelling")
    c = present.card(dev("nas", up=False), [dev("nas", up=False)], [j], 0)
    assert c["job"]["cancelling"] and c["job"]["text"] == "Cancelling"


def test_cancelled_bulk_counts_what_finished():
    gone = {"ok": False, "cancelled": True, "stages": [], "error": "x", "note": "no wake signal was sent"}
    j = job("wake", "lab", state="cancelled", devices=["a", "b"], error="cancelled by ui",
            results={"a": {"ok": True, "stages": [], "error": None}, "b": gone})
    v = present.job_view(j, [dev("a"), dev("b", up=False)])
    assert v["title"] == "Waking 2 machines: cancelled" and v["now"] == "1 of 2 finished before that."
    assert [p["state"] for p in v["parts"]] == ["ok", "cancelled"]
    assert present.card(dev("b", up=False), [dev("b", up=False)], [j], 101)["job"] is None


def test_a_refused_later_attempt_does_not_hide_the_running_job():
    r = {"nas": {"ok": False, "error": None, "stages": [{"stage": "lock", "ok": False, "detail": "action in progress"}]}}
    late, going = job("wake", "nas", (), "failed", results=r), {**job("wake", "nas"), "id": "j0"}
    c = present.card(dev("nas", up=False), [dev("nas", up=False)], [late, going], 101)
    assert c["job"]["id"] == "j0" and c["job"]["state"] == "running"
