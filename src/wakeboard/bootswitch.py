"""One-time firmware boot entries: make the next start (only) go to another system.

Linux uses efibootmgr, Windows uses bcdedit. The wanted entry is matched by its exact
description HERE, on the command output: the configured text never reaches a remote command
line. Only a parsed 4-hex number or GUID does, and both are checked again before use.

`run` is Actions._run_priv: run(device, cmd, timeout=...) -> RunResult (it adds sudo).
"""
import logging
import re

from wakeboard.devices import Device
from wakeboard.ssh import RunResult, powershell

log = logging.getLogger(__name__)

TIMEOUT = 45        # PowerShell takes seconds to start on a slow machine
CLEAR_TIMEOUT = 15  # best effort, often against a machine that is going away

_EFI_ENTRY = re.compile(r"Boot([0-9A-Fa-f]{4})\* (.*)")
_EFI_NEXT = re.compile(r"^BootNext: ([0-9A-Fa-f]{4})\s*$", re.M)
_EFI_REF = re.compile(r"[0-9A-Fa-f]{4}")
_GUID = r"\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}"
_BCD_REF = re.compile(_GUID)
_BCD_ID = re.compile(rf"^identifier\s+({_GUID})\s*$", re.M)  # not {bootmgr} and other aliases
_BCD_DESC = re.compile(r"^description[ \t]+(.*)$", re.M)
_BCD_NEXT = re.compile(rf"^bootsequence\s+({_GUID})\s*$", re.M)


class BootEntryError(Exception):
    """The one-time boot entry was not found, not set, or could not be verified."""


def _one(found: list[str], entry: str, kind: str) -> str:
    if not found:
        raise BootEntryError(f"no {kind} named '{entry}'")
    if len(found) > 1:
        raise BootEntryError(f"{len(found)} boot entries are named '{entry}'; rename or remove the extra ones")
    return found[0]


def parse_efibootmgr(text: str, entry: str) -> str:
    """The number of the one active entry with this description (a TAB + device path may follow)."""
    found = []
    for line in text.splitlines():
        m = _EFI_ENTRY.fullmatch(line.rstrip())
        if m and entry and m[2].split("\t", 1)[0].strip() == entry:
            found.append(m[1].upper())
    return _one(found, entry, "active boot entry")


def parse_bcd_firmware(text: str, entry: str) -> str:
    """The GUID of the one `bcdedit /enum firmware` block with this description."""
    found = []
    for block in re.split(r"\n\s*\n", text.replace("\r\n", "\n")):
        ident, desc = _BCD_ID.search(block), _BCD_DESC.search(block)
        if ident and desc and entry and desc[1].strip() == entry:
            found.append(ident[1])
    return _one(found, entry, "boot entry")


def _bcdedit(args: str) -> str:
    return powershell(f"$ProgressPreference='SilentlyContinue'; bcdedit {args}; exit $LASTEXITCODE")


async def _checked(run, device: Device, cmd: str, what: str) -> str:
    r: RunResult = await run(device, cmd, timeout=TIMEOUT)
    if r.exit != 0:
        text = (r.stderr.strip() or r.stdout.strip())[:300]
        raise BootEntryError(f"{what} failed (exit {r.exit})" + (f": {text}" if text else ""))
    return r.stdout


async def find_entry(run, source: Device, entry: str) -> str:
    """Look the entry up from the running system `source`. Read-only."""
    if source.type == "windows":
        return parse_bcd_firmware(
            await _checked(run, source, _bcdedit("/enum firmware"), "listing boot entries"), entry)
    return parse_efibootmgr(await _checked(run, source, "efibootmgr", "listing boot entries"), entry)


async def set_once(run, source: Device, ref: str) -> None:
    """Select `ref` (from find_entry) for the next start only, and read it back."""
    windows = source.type == "windows"
    if not (_BCD_REF if windows else _EFI_REF).fullmatch(ref):
        raise BootEntryError("unexpected boot entry id")
    what = "setting the one-time boot entry"
    if windows:
        await _checked(run, source, _bcdedit(f"/set '{{fwbootmgr}}' bootsequence '{ref}'"), what)
        out = await _checked(run, source, _bcdedit("/enum '{fwbootmgr}'"), "reading it back")
        m = _BCD_NEXT.search(out.replace("\r\n", "\n"))
    else:
        await _checked(run, source, f"efibootmgr -n {ref}", what)
        m = _EFI_NEXT.search(await _checked(run, source, "efibootmgr", "reading it back"))
    if m is None or m[1].lower() != ref.lower():
        raise BootEntryError("the one-time boot entry was not accepted by the firmware")


async def clear(run, source: Device) -> bool:
    """Best effort: forget the one-time entry, so a later restart is a normal one."""
    cmd = (_bcdedit("/deletevalue '{fwbootmgr}' bootsequence") if source.type == "windows"
           else "efibootmgr -N")
    try:
        return (await run(source, cmd, timeout=CLEAR_TIMEOUT)).exit == 0
    except Exception as e:
        log.warning("clearing the one-time boot entry on %s failed: %s", source.name, type(e).__name__)
        return False
