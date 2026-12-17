# OS switching + UI redesign

Goal: one-press OS switching for dual-boot machines, and a UI that is fast, calm and pleasant on a phone.
Constraints: runs on a Raspberry Pi 3B. No new runtime dependencies, no build step, no external assets, CSP stays
`default-src 'self'` (no inline script/style). Must work under WAKEBOARD_BASE_PATH. Existing safety rules stay
(audit first, confirm, self exclusion, CSRF). This repo is public: no real hostnames, IPs, MACs or names in code, tests or docs.

## Model
A dual-boot machine is two or more ordinary devices (one per OS, each with its own host/user/type) sharing `machine`.
New Device fields (migration 4, all default ''): `machine` (same charset as a device name, or empty), `os_label` (display, max 32,
no control chars), `boot_entry` (firmware boot entry description that starts this OS; max 128, printable, no quotes/backslash/backtick/$/newline).
Siblings = other devices with the same non-empty `machine`. A device is switchable-to when it has a sibling and a `boot_entry`.

## Task 1: backend  [x when done]
- [ ] devices.py/db.py: fields + validation + migration test from the previous schema.
- [ ] New `bootswitch.py`, pure builders/parsers plus SSH calls:
  - Linux source: `efibootmgr`; find lines `BootXXXX* <description>` where description equals boot_entry, ignoring a trailing
    tab + device path (efibootmgr separates with a TAB). Exactly one match or fail. `efibootmgr -n XXXX`, then re-read and require
    `BootNext: XXXX`. Commands go through Actions._run_priv (sudo -n rules). Only the parsed 4-hex id reaches a command line.
  - Windows source: `powershell -NoProfile -EncodedCommand <utf-16le b64>`; `bcdedit /enum firmware`, split on blank lines, exact
    description match, take the GUID, `bcdedit /set '{fwbootmgr}' bootsequence <guid>`, re-read `bcdedit /enum '{fwbootmgr}'` and require
    it. boot_entry is passed into the script as a base64 literal, never interpolated. Set $ProgressPreference='SilentlyContinue'.
  - clear function (best effort): Linux `efibootmgr -N`; Windows `bcdedit /deletevalue '{fwbootmgr}' bootsequence`.
- [ ] Actions.switch_os(target, siblings, progress): hold the locks of ALL siblings (stable order, refuse with LOCKED if any is held).
  Also make wake/shutdown/reboot of any sibling refuse while a switch holds the locks (they share per-device locks, so this follows).
  Stages: `find` (which sibling answers on its SSH TCP port; use the tcp probe, NOT ping: Windows blocks ping) ->
  already target: ok "already running"; none up: fail "machine is off; wake it first" ->
  `guests` (graceful stop, only when the source is proxmox with graceful-proxmox mode) -> `boot_entry` (set + verify) ->
  `restart` (_power_cmd; on failure clear the one-time entry) -> `leave` (source stops answering; 2 failed tcp probes) ->
  `arrive` (poll target and source every 3 s until wake_timeout: target answers = ok; source answers again for 2 probes = fail
  "came back in <source label> instead"; timeout = fail "neither system answered").
- [ ] Jobs: new `jobs.py` JobManager (in memory, newest 50 kept). Job: id, kind, target, title, device names, state running|ok|failed,
  stages (live through `progress`), error, results, started_at, finished_at. Service power methods gain optional `progress(device_name, StageResult)`.
  Tasks are strongly referenced, cancelled on shutdown. Validation errors (confirmation, unknown target...) must surface BEFORE the
  job is created, so split validation from execution in Service without duplicating rules.
- [ ] Service.switch_os(target, caller, confirm=False): single device; destructive, so audit attempt first; confirm is required
  (ConfirmationRequired naming the OS being left and the one being started); self rule covers every sibling. list_devices/_device_dict expose
  the new fields, `siblings`, `switchable`. Wake of a device whose sibling is up fails clearly ("machine is running <label>; switch instead")
  without sending a packet. Bulk shutdown/reboot act only on siblings that are up when another sibling of the machine is up.
- [ ] REST `POST /api/v1/switch_os` and MCP tool `switch_os(target, confirm)` with the same safety text.
- [ ] Poller default interval 10 s; switch/wake/shutdown update `state` on completion. Poller must not blank state between rounds.

## Task 2: UI  [x when done]
Server-rendered Jinja, htmx stays for simple swaps, one small vanilla `static/app.js`. Everything keeps working without JavaScript
(forms POST, confirm pages).
- [ ] POST actions over JS start a job and return at once (202 JSON job id). `GET /jobs/{id}` JSON, `GET /jobs` active+recent.
  Session + CSRF as everywhere. Without JS keep the blocking result page.
- [ ] Every press answers at once: `<dialog>` bottom sheet on phones / centred popup on desktop. Destructive: states plainly what will
  happen, one clear confirm button, Cancel focused. Then the same popup shows live steps in human words (map stage ids to sentences,
  raw detail under "Details"), elapsed time, end state, retry on failure. It can be dismissed; the job goes on, shown on the card,
  and a toast announces the end.
- [ ] Cards: one per machine. Dual-boot cards merge siblings: the machine name, what is running now, and a segmented OS control
  (e.g. Proxmox | Windows) with the running one marked; pressing the other opens the switch popup. Off: Wake is the primary button.
  Up: Shut down / Reboot behind a compact "Power" menu. No destructive button is ever the most prominent one. Show uptime/CPU temp/mem
  when known. Type icons are inline SVG symbols in the page.
- [ ] Refresh: app.js polls the cards fragment every 5 s (2 s while a job runs, paused when the tab is hidden, at once on return); ETag/304;
  swap only changed cards, never steal focus, close menus or move scroll. Show a quiet "Can't reach Wakeboard" bar when polling fails.
- [ ] Bulk actions move into one "All machines" menu, out of the way. Device page: group into Status, Power, Setup (collapsed), History.
  Form: required fields first, then Dual boot and Advanced sections, with short help. Style the login, settings, audit and error pages the same.
- [ ] Look: own identity, light + dark via prefers-color-scheme, system fonts, CSS variables, 44 px touch targets, visible focus,
  prefers-reduced-motion, AA contrast, 320 px width works. PWA: manifest + icons so it installs on a phone (respect base path).
- [ ] basepath: app.js reads the prefix from a `data-base` attribute on <body>. Manifest start_url/scope relative.

## Task 3: verify, document, ship
- [ ] Full pytest; browser check at 390 px and 1280 px, light and dark, with and without base path, against a fake backend.
- [ ] README: dual boot section (what boot_entry is, how to list entries), jobs, switch_os API/MCP.
- [ ] Review diff, merge to main, push, wait for the image build, deploy, live check.
