"""What the web UI says: cards, confirmation texts and job progress in human words.

Pure functions over the dicts that Service.list_devices() and JobManager return, so the
pages, the popup (JSON) and the pages without JavaScript all say the same thing.
URLs in these dicts are relative ("devices/x/wake"): JSON is not rewritten by
BasePathMiddleware, so the script joins them to the base path itself.
"""
import re
from urllib.parse import quote

from wakeboard.actions import LOCKED

TYPE_LABELS = {"linux": "Linux", "debian": "Debian", "ubuntu": "Ubuntu", "arch": "Arch", "fedora": "Fedora",
               "proxmox": "Proxmox", "windows": "Windows"}
SWITCH_SECONDS = 70       # a typical OS switch, until this server has timed one itself
FAILURE_SHOWN = 300       # seconds a failed action stays on the card
MAX_SEGMENTS = 4


def q(v) -> str:
    return quote(str(v), safe="")


def label(d: dict) -> str:
    """What to call this system (the same rule as Device.label)."""
    return d["os_label"] or d["name"]


def title_of(d: dict) -> str:
    """The name of the computer: its machine name when it has several systems."""
    return d["machine"] if d["siblings"] else d["name"]


def full_name(d: dict) -> str:
    return f"{title_of(d)} ({label(d)})" if d["siblings"] else d["name"]


def family(d: dict, devices: list[dict]) -> list[dict]:
    """Every system of the same computer, d included."""
    names = {d["name"], *d["siblings"]}
    return [x for x in devices if x["name"] in names]


def sentence(text: str | None) -> str:
    text = (text or "").strip()
    if text == LOCKED:
        return "Another action is already running on this machine."
    if text.startswith("no MAC"):
        return "No MAC address is set, so there is nothing to wake. Add it under Edit."
    m = re.match(r"timed out after ([\d.]+)s", text)
    if m:
        return f"No answer after {float(m[1]):.0f} seconds."
    if not text:
        return ""
    text = text[0].upper() + text[1:]
    return text if text[-1] in ".?:" else text + "."


# ---- confirmations ------------------------------------------------------------------

def _guests(d: dict) -> str:
    """'3 running VMs and 1 container' when known, otherwise 'any running VMs and containers'."""
    info = d.get("info") or {}
    vms, cts = info.get("vms_running"), info.get("cts_running")
    if vms is None or cts is None:
        return "any running VMs and containers"
    parts = [f"{n} {one if n == 1 else one + 's'}" for n, one in ((vms, "running VM"), (cts, "container")) if n]
    return " and ".join(parts)


def _ask(action: str, target: str, **kw) -> dict:
    return {"action": action, "target": target, "title": "", "body": [], "warn": None, "yes": "", "tone": "stop",
            "doing": "", "post": f"devices/{q(target)}/{action}", "fields": {}, "lists": [], **kw}


def ask_device(action: str, d: dict, devices: list[dict], *, preset: str | None = None,
               preset_label: str | None = None) -> dict:
    """The confirmation of one action on one device."""
    name, systems = title_of(d), family(d, devices)
    up = [x for x in systems if x["up"]]
    pve = d["type"] == "proxmox"
    a = _ask(action, d["name"])
    if action in ("shutdown", "reboot", "switch-os", "wake-test") and any(x["is_self"] for x in systems):
        a["warn"] = (f"{name} is the machine Wakeboard runs on (or hosts it). This takes Wakeboard offline, "
                     "and Wakeboard cannot wake its own host.")
    if action == "switch-os":
        return _ask_switch(a, d, name, systems)
    if action == "shutdown":
        a.update(title=f"Shut down {name}?", yes="Shut down", doing=f"Shutting down {name}")
        guests = _guests(d) if pve and d["shutdown_mode"] == "graceful-proxmox" else ""
        if guests:
            a["body"].append(f"Wakeboard stops {guests} first, then turns the machine off.")
        if d["type"] == "windows":
            a["body"].append("Save any open work on it first.")
        a["body"].append("It stays off until you wake it." if any(x["mac"] for x in systems) else
                         "No MAC address is set, so Wakeboard cannot wake it again. You will need its power button.")
    elif action == "reboot":
        a.update(title=f"Restart {name}?", yes="Restart", doing=f"Restarting {name}")
        guests = _guests(d) if pve else ""
        a["body"].append("It goes offline while it restarts" + (f", along with {guests}." if guests else "."))
        if d["type"] == "windows":
            a["body"].append("Save any open work on it first.")
        if d["siblings"]:
            a["body"].append("The firmware picks the system that starts. To choose it, switch instead.")
    elif action == "wake-test":
        a.update(title=f"Run a wake test on {name}?", yes="Shut down and wake", doing=f"Testing wake on {name}",
                 body=[f"The wake test shuts {name} down and wakes it again.",
                       "If waking fails, you will need its power button."])
    elif action == "enable-wol":
        a.update(title=f"Turn on Wake-on-LAN on {name}?", yes="Turn on", tone="main",
                 doing=f"Turning on Wake-on-LAN on {name}", fields={"preset": preset or "auto"},
                 body=[f"This changes the network configuration of {name} over SSH and keeps it across restarts.",
                       f"Method: {preset_label or preset or 'auto'}. It needs passwordless sudo or a root or "
                       "administrator login."])
    elif action == "delete":
        a.update(title=f"Remove {d['name']}?", yes="Remove", doing=f"Removing {d['name']}",
                 body=["This removes it from Wakeboard. The machine itself is not touched."])
    elif action == "ack-host-key":
        a.update(title=f"Accept the new host key of {d['name']}?", yes="Accept new key",
                 doing="Forgetting the old host key",
                 body=["Only do this if you know why it changed, for example after a reinstall. "
                       "Otherwise something else may be answering at this address."])
    return a


def _ask_switch(a: dict, d: dict, name: str, systems: list[dict]) -> dict:
    if all(x["up"] is False for x in systems):
        wake = wake_target([d])
        return {**a, "title": f"{name} is off", "warn": None, "yes": f"Wake {name}" if wake else "",
                "tone": "go", "doing": f"Waking {name}", "post": f"devices/{q(d['name'])}/wake",
                "body": ["It has to be running before it can change system. Wake it first, then switch."]}
    source = next((x for x in systems if x["up"] and x["name"] != d["name"]), None)
    a.update(title=f"Restart into {label(d)}?", yes=f"Restart into {label(d)}", tone="main",
             doing=f"Switching {name} to {label(d)}")
    was = label(source) if source else "The running system"
    guests = _guests(source) if source and source["type"] == "proxmox" else ""
    a["body"].append(f"{was} will shut down" + (f", along with {guests}." if guests else "."))
    if source and source["type"] == "windows":
        a["body"].append("Save any open work on it first.")
    a["body"].append(f"This usually takes about {SWITCH_SECONDS} seconds.")
    return a


def ask_bulk(action: str, target: str, affected: list[dict], excluded: list[dict], idle: list[dict]) -> dict:
    n = len(affected)
    count = f"{n} machine{'' if n == 1 else 's'}"
    verb, doing = {"shutdown": ("Shut down", "Shutting down"), "reboot": ("Restart", "Restarting")}[action]
    a = _ask(action, target, title=f"{verb} {count}?", yes=f"{verb} {count}", doing=f"{doing} {count}",
             post=f"bulk/{action}", fields={"target": target})
    if not n:
        a.update(title="Nothing to do", yes="", body=["No machine here can be targeted right now."])
    for head, items in (("Affected", affected),
                        ("Excluded because they run or host Wakeboard", excluded),
                        ("Skipped because their machine runs another system", idle)):
        if items:
            a["lists"].append({"head": head, "names": sorted(full_name(d) for d in items)})
    return a


# ---- jobs ---------------------------------------------------------------------------

_GUEST_STAGES = ("guests", "guest_shutdown", "guest_wait", "force_stop", "verify_stopped")
_GUEST = (_GUEST_STAGES, "Stop virtual machines and containers", "Stopping virtual machines and containers")
_WAKE = [(("sibling",), "Check which system is running", None),
         (("magic_packet",), "Send the wake signal", "Sending the wake signal"),
         (("ping",), "Wait for {name} to start", "Waiting for {name} to start"),
         (("ssh",), "Wait for it to accept connections", "Almost there: waiting for it to accept connections"),
         (("pvesh",), "Wait for Proxmox to be ready", "Waiting for Proxmox to be ready")]
_DOWN = [(("precheck",), "Check that it is on", "Checking that it is on"), _GUEST,
         (("shutdown",), "Tell it to shut down", "Telling it to shut down"),
         (("down",), "Wait until it is off", "Waiting until it is off")]
# kind -> [(stage ids, the step, what is happening meanwhile)]; a step without "meanwhile"
# is only shown when it really happened
_STEPS = {
    "wake": _WAKE,
    "shutdown": _DOWN,
    "reboot": [_DOWN[0], (("reboot",), "Tell it to restart", "Telling it to restart"),
               (("down",), "Wait until it has stopped", "Waiting for it to stop"),
               (("up",), "Wait for it to come back", "Waiting for it to come back")],
    "switch_os": [(("find",), "Find the running system", "Checking which system is running"), _GUEST,
                  (("boot_entry",), "Choose {label} for the next start", "Choosing {label} for the next start"),
                  (("restart",), "Restart {name}", "Telling {name} to restart"),
                  (("leave",), "Wait for {source} to shut down", "Waiting for {source} to shut down"),
                  (("clear_entry",), "Undo the choice of system", None),
                  (("arrive",), "Wait for {label} to start", "Waiting for {label} to start")],
    "wake_test": _DOWN + _WAKE,
    "wake_check": [(("wol_check",), "Read the network settings", "Reading the network settings over SSH")],
    "enable_wol": [(("detect",), "Find the network card and method", "Changing the network settings over SSH"),
                   (("apply",), "Change the settings", "Changing the settings"),
                   (("verify",), "Check the result", "Checking the result"),
                   (("adopt",), "Save the MAC address", None)],
}
_TITLES = {  # running, done, failed
    "wake": ("Waking {name}", "{name} is on", "{name} did not wake"),
    "shutdown": ("Shutting down {name}", "{name} is off", "{name} did not shut down"),
    "reboot": ("Restarting {name}", "{name} is back on", "{name} did not restart"),
    "switch_os": ("Switching {name} to {label}", "{name} is running {label}", "{name} did not switch to {label}"),
    "wake_test": ("Testing wake on {name}", "{name} passed the wake test", "{name} failed the wake test"),
    "wake_check": ("Checking Wake-on-LAN on {name}", "Wake-on-LAN is ready on {name}",
                   "Could not check Wake-on-LAN on {name}"),
    "enable_wol": ("Turning on Wake-on-LAN on {name}", "Wake-on-LAN is on for {name}",
                   "Could not turn on Wake-on-LAN on {name}"),
}
_BULK_TITLES = {
    "wake": ("Waking {n} machines", "{n} machines are on", "{bad} of {n} machines did not wake"),
    "shutdown": ("Shutting down {n} machines", "{n} machines are off", "{bad} of {n} machines did not shut down"),
    "reboot": ("Restarting {n} machines", "{n} machines are back on", "{bad} of {n} machines did not restart"),
    "wake_check": ("Checking {n} machines", "{n} machines checked", "{bad} of {n} machines could not be checked"),
}
SHORT = {"wake": "Waking", "shutdown": "Shutting down", "reboot": "Restarting", "switch_os": "Switching to {label}",
         "wake_test": "Testing wake", "wake_check": "Checking Wake-on-LAN", "enable_wol": "Turning on Wake-on-LAN"}
_RETRY = {"wake": "wake", "shutdown": "shutdown", "reboot": "reboot", "switch_os": "switch-os",
          "wake_test": "wake-test", "wake_check": "wol-check"}


def _words(kind: str, d: dict | None, name: str, devices: list[dict]) -> dict:
    if d is None:
        return {"name": name, "label": name, "source": "the old system"}
    others = [x for x in family(d, devices) if x["name"] != name]
    return {"name": title_of(d), "label": label(d),
            "source": label(others[0]) if len(others) == 1 else "the old system"}


def _expects_guests(kind: str, d: dict | None, devices: list[dict]) -> bool:
    if d is None:
        return False
    if kind == "switch_os":
        others = [x for x in family(d, devices) if x["name"] != d["name"]]
        if len(others) != 1:
            return False
        d = others[0]
    return d["type"] == "proxmox" and d["shutdown_mode"] == "graceful-proxmox"


def _steps(kind: str, stages: list[dict], over: bool, d: dict | None, words: dict, devices: list[dict]) -> list[dict]:
    """The checklist of one device. A step is done once a later one has begun, so a step
    that consists of several stages (stopping guests) stays current until it is really over."""
    plan = _STEPS.get(kind, [])
    used, rows, i = set(), [], 0
    where = {}                                          # stage index -> plan index
    for si, s in enumerate(stages):                     # stages arrive in plan order
        pi = next((k for k in range(i, len(plan)) if s["stage"] in plan[k][0]), None)
        if pi is not None:
            where[si], i = pi, pi
            used.add(pi)
    last = max(used, default=-1)
    failed = any(not s["ok"] for s in stages)
    for pi, (ids, text, doing) in enumerate(plan):
        mine = [s for si, s in enumerate(stages) if where.get(si) == pi]
        if not mine:
            skip = (doing is None or pi < last or over or failed
                    or (ids is _GUEST_STAGES and not _expects_guests(kind, d, devices))
                    or (ids == ("pvesh",) and (d is None or d["type"] != "proxmox")))
            if not skip:
                rows.append({"text": text, "doing": doing, "state": "todo", "detail": ""})
            continue
        bad = any(not s["ok"] for s in mine)
        waiting = ids is _GUEST_STAGES and pi == last and not over and not bad
        rows.append({"text": text, "doing": doing, "state": "failed" if bad else "now" if waiting else "done",
                     "detail": "; ".join(s["detail"] for s in mine if s["detail"])})
    for si, s in enumerate(stages):                     # a stage this table does not know
        if si not in where and s["stage"] != "lock":
            rows.append({"text": s["stage"].replace("_", " ").capitalize(), "doing": None,
                         "state": "done" if s["ok"] else "failed", "detail": s["detail"]})
    if not over and not failed and not any(r["state"] == "now" for r in rows):
        nxt = next((r for r in rows if r["state"] == "todo"), None)
        if nxt:
            nxt["state"] = "now"
    return [{**r, "text": r["text"].format(**words), "doing": (r["doing"] or r["text"]).format(**words)}
            for r in rows]


def _part(job: dict, name: str, devices: list[dict], bulk: bool) -> dict:
    """One device of a job."""
    kind = job["kind"]
    d = next((x for x in devices if x["name"] == name), None)
    words = _words(kind, d, name, devices)
    res = (job["results"] or {}).get(name)
    over = job["state"] != "running"
    stages = res["stages"] if res and res.get("stages") else [s for s in job["stages"] if s["device"] == name]
    steps = _steps(kind, stages, over, d, words, devices)
    bad = next((s for s in stages if not s["ok"]), None)
    now = next((s["doing"] for s in steps if s["state"] == "now"), "")
    part = {"names": [name], "title": words["name"], "state": "running", "now": now or "Finishing",
            "steps": steps, "head": None}
    if res and res.get("cancelled"):
        part.update(state="cancelled", now=sentence(res["note"]))
    elif bad and kind == "wake" and (bad["stage"] == "sibling" or bad["detail"].startswith("machine started ")):
        # The computer is on, only not in the system that was asked for.
        other = bad["detail"].split(";")[0].removeprefix("machine started ").removeprefix("machine is running ")
        other = other.removesuffix(" instead")
        part.update(state="ok", now=f"Running {other}", head=f"{words['name']} is on, running {other}",
                    steps=[{**s, "state": "done"} for s in steps])
    elif bad and bad["stage"] == "precheck" and bad["detail"] == "already down" and (kind == "shutdown" or bulk):
        part.update(state="ok", now="It was already off" if kind == "shutdown" else "Off, so not restarted",
                    head=f"{words['name']} was already off", steps=[{**s, "state": "done"} for s in steps])
    elif bad or (res and not res["ok"]):
        why = (res or {}).get("error") or (bad or {}).get("detail")
        if bad and bad["stage"] == "precheck" and why == "already down":
            why = "it is off; wake it instead"
        part.update(state="failed", now=sentence(why) or "It failed without saying why.")
        if any(s["stage"] == "clear_entry" and not s["ok"] for s in stages):
            part["now"] += " " + sentence(stages[-1]["detail"])
        if not over and not res:
            part["state"] = "running"                   # e.g. still undoing the boot entry
    elif res:
        part.update(state="ok", now={"wake": "On", "shutdown": "Off", "reboot": "Back on"}.get(kind, "Done") if bulk
                    else "Done")
        if kind == "switch_os" and len(stages) == 1:
            part["head"] = f"{words['name']} is already running {words['label']}"
        if kind == "wake_check":
            notes = "; ".join((res.get("report") or {}).get("notes") or [])
            part["now"] = sentence(notes) or ("It can be woken." if res.get("ready") else "Not ready.")
            if not res.get("ready"):
                part["head"] = f"Wake-on-LAN is not ready on {words['name']}"
    elif over:
        part.update(state="failed", now=sentence(job["error"]))
    part["words"] = words
    return part


def _merge_woken(parts: list[dict]) -> list[dict]:
    """Waking a group asks every system of a dual-boot machine, but only one can start."""
    out: dict[str, dict] = {}
    rank = {"ok": 0, "running": 1, "cancelled": 2, "failed": 3}
    for p in parts:
        seen = out.get(p["title"])
        if seen is None:
            out[p["title"]] = p
        else:
            best = min(seen, p, key=lambda x: rank[x["state"]])
            out[p["title"]] = {**best, "names": seen["names"] + p["names"]}
    return list(out.values())


def job_view(job: dict, devices: list[dict], history: list[dict] = ()) -> dict:
    """The job as the popup shows it."""
    kind, bulk = job["kind"], len(job["devices"]) > 1
    parts = [_part(job, n, devices, bulk) for n in job["devices"]]
    if kind == "wake":
        parts = _merge_woken(parts)
    running = job["state"] == "running"
    bad = [p for p in parts if p["state"] == "failed"]
    cancelled = job["state"] == "cancelled"
    cancelling = running and bool(job.get("cancelled_by"))
    state = "running" if running else "cancelled" if cancelled else "failed" if bad or (not parts and job["error"]) else "ok"
    which = {"running": 0, "cancelled": 0, "ok": 1, "failed": 2}[state]
    if len(parts) == 1:
        p = parts[0]
        title = (p["head"] if not running and p["head"] else
                 _TITLES.get(kind, (job["title"],) * 3)[which].format(**p["words"]))
        now = p["now"]
    else:
        title = _BULK_TITLES.get(kind, (job["title"],) * 3)[which].format(n=len(parts), bad=len(bad))
        done = sum(p["state"] != "running" for p in parts)
        now = f"{done} of {len(parts)} finished" if running else ""
        if cancelled:
            now = f"{sum(p['state'] != 'cancelled' for p in parts)} of {len(parts)} finished before that."
    if cancelled:
        title += ": cancelled"
    if cancelling:
        now = "Cancelling"
    times = sorted(j["elapsed_s"] for j in history
                   if j["kind"] == kind and j["target"] == job["target"] and j["state"] == "ok" and j["elapsed_s"] > 5)
    typical = round(times[len(times) // 2]) if times else SWITCH_SECONDS if kind == "switch_os" else None
    retry = None
    if state in ("failed", "cancelled") and kind in _RETRY:
        single = len(job["devices"]) == 1 and job["devices"][0] == job["target"]
        path = _RETRY[kind]
        retry = {"action": path, "target": job["target"],
                 "ask": kind not in ("wake", "wake_check"),   # the others ask for confirmation again
                 "post": f"devices/{q(job['target'])}/{path}" if single else f"bulk/{path}",
                 "fields": {} if single else {"target": job["target"]}}
    return {"state": state, "cancelling": cancelling, "title": title, "now": now, "typical_s": typical, "retry": retry,
            "parts": [{k: p[k] for k in ("names", "title", "state", "now", "steps")} for p in parts]}


# ---- cards ---------------------------------------------------------------------------

def wake_target(systems: list[dict]) -> dict | None:
    """The system to wake. The firmware decides what really starts, so prefer the usual default:
    the one that is not Windows."""
    return next(iter(sorted((d for d in systems if d["mac"]), key=lambda d: d["type"] == "windows")), None)


def uptime(s) -> str:
    if s is None:
        return "-"
    s = int(s)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m"


def stats(info: dict | None) -> list[tuple[str, str]]:
    info = info or {}
    out = []
    if info.get("uptime_s") is not None:
        out.append(("Uptime", uptime(info["uptime_s"])))
    if info.get("cpu_temp_c") is not None:
        out.append(("CPU", f"{info['cpu_temp_c']:.0f} °C"))
    if info.get("mem_used_pct") is not None:
        out.append(("Memory", f"{info['mem_used_pct']:.0f}%"))
    return out


def card(d: dict, devices: list[dict], jobs: list[dict], now: float) -> dict:
    """One computer, with all of its systems."""
    systems = family(d, devices)
    up = [x for x in systems if x["up"]]
    active = up[0] if len(up) == 1 else None
    state = "up" if up else "unknown" if any(x["up"] is None for x in systems) else "down"
    names = {x["name"] for x in systems}
    c = {"key": title_of(d), "title": title_of(d), "systems": [], "state": state, "active": active,
         "main": active or (d if d["name"] in names and len(systems) == 1 else systems[0]),
         "is_self": any(x["is_self"] for x in systems), "stats": stats(active["info"]) if active else [],
         "status": "Off" if state == "down" else "Checking", "note": None, "job": None, "moving": False,
         "wake": wake_target(systems), "on_index": None, "power": []}
    if state == "up":
        c["status"] = f"Running {label(active)}" if active and len(systems) > 1 else "On"
        if active is None:
            c["status"] = "On, system unclear"
            c["note"] = "More than one system answers. Give each its own address."
    if len(systems) > 1:
        for i, x in enumerate(systems[:MAX_SEGMENTS]):
            c["systems"].append({"name": x["name"], "label": label(x), "type": x["type"], "on": x is active,
                                 "switchable": x["switchable"], "going": False,
                                 "ask": ask_device("switch-os", x, devices)})
            if x is active:
                c["on_index"] = i
        missing = [label(x) for x in systems if not x["switchable"] and x is not active]
        if missing and not c["note"]:
            c["note"] = f"Add a boot entry for {' and '.join(missing)} to switch to it."
    if state == "down" and c["wake"] is None:
        c["note"] = "Add a MAC address to wake it from here."
    on = active or (up[0] if up else c["main"])
    c["power"] = [{"action": a, "text": t, "target": on["name"], "ask": ask_device(a, on, devices)}
                  for a, t in (("reboot", "Restart"), ("shutdown", "Shut down"))]
    _attach_job(c, names, devices, jobs, now)
    return c


def _attach_job(c: dict, names: set[str], devices: list[dict], jobs: list[dict], now: float) -> None:
    mine = [j for j in jobs if names & set(j["devices"]) and j["kind"] in SHORT]
    if not mine:
        return
    # The newest, but a running one first: a later attempt that was refused must not hide it.
    job = min(mine, key=lambda j: j["state"] != "running")
    view = job_view(job, devices)
    part = next((p for p in view["parts"] if names & set(p["names"])), None)
    if part is None:
        return
    if job["state"] == "running" and part["state"] == "running":
        d = next((x for x in devices if x["name"] in part["names"]), None)
        c["job"] = {"id": job["id"], "state": "running", "cancelling": view["cancelling"],
                    "text": "Cancelling" if view["cancelling"] else part["now"]}
        c["state"] = "busy"
        c["status"] = SHORT[job["kind"]].format(label=label(d) if d else "")
        if job["kind"] == "switch_os":
            for i, s in enumerate(c["systems"]):
                if s["name"] == job["target"]:
                    s["going"], c["on_index"], c["moving"] = True, i, True
    elif part["state"] == "failed" and now - (job["finished_at"] or now) < FAILURE_SHOWN:
        title = view["title"] if len(view["parts"]) == 1 else part["now"]
        c["job"] = {"id": job["id"], "state": "failed", "text": title}


def cards(devices: list[dict], jobs: list[dict], now: float) -> list[dict]:
    out, seen = [], set()
    for d in devices:
        if d["name"] not in seen:
            seen |= {d["name"], *d["siblings"]}
            out.append(card(d, devices, jobs, now))
    return out
