"""Firmware boot entries: parsers and the exact remote commands. All fakes."""
import base64

import pytest

from wakeboard import bootswitch
from wakeboard.bootswitch import BootEntryError
from wakeboard.devices import Device
from wakeboard.ssh import RunResult

GUID_A = "{11111111-2222-3333-4444-555555555555}"
GUID_B = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"

EFI = ("BootCurrent: 0001\n"
       "Timeout: 1 seconds\n"
       "BootOrder: 0001,0000,000A,0006\n"
       "Boot0000* example os\tHD(2,GPT,0000,0x800,0x100000)/File(\\EFI\\example\\shimx64.efi)\n"
       "Boot0001* Example Windows\tHD(1,GPT,0000,0x800,0x32000)/File(\\EFI\\x.efi)57494e\n"
       "Boot0003  sleeping os\tHD(3,GPT)\n"
       "Boot0006* Optical Drive \tBBS(CDROM,,0x0)\n"
       "Boot000A* Example USB Stick\tPciRoot(0x0)/Pci(0x1a,0x0)AMBO\n")

BCD = "\r\n".join([
    "", "Firmware Boot Manager", "---------------------",
    "identifier              {fwbootmgr}",
    "displayorder            {bootmgr}", f"                        {GUID_A}", f"                        {GUID_B}",
    "timeout                 1",
    "", "Windows Boot Manager", "--------------------",
    "identifier              {bootmgr}", "device                  partition=S:",
    "description             Windows Boot Manager",
    "", "Firmware Application (101fffff)", "-------------------------------",
    f"identifier              {GUID_A}", "device                  partition=S:",
    "path                    \\EFI\\example\\shimx64.efi", "description             example os",
    "", "Firmware Application (101fffff)", "-------------------------------",
    f"identifier              {GUID_B}", "description             Example USB Stick", "", ""])


def linux(**kw):
    return Device(name="lin", host="192.0.2.1", **kw)


def windows():
    return Device(name="win", host="192.0.2.2", type="windows", ssh_user="admin")


def decode(cmd: str) -> str:
    """The script inside an encoded PowerShell command; any other command unchanged."""
    if not cmd.startswith("powershell "):
        return cmd
    script = base64.b64decode(cmd.split()[-1]).decode("utf-16-le")
    return script.removeprefix("$ProgressPreference='SilentlyContinue'; ").removesuffix("; exit $LASTEXITCODE")


class Run:
    """Stands in for Actions._run_priv: canned replies by (decoded) command."""

    def __init__(self, replies):
        self.replies, self.cmds = replies, []

    async def __call__(self, device, cmd, timeout=30):
        self.cmds.append(decode(cmd))
        r = self.replies.get(self.cmds[-1], "")
        return r if isinstance(r, RunResult) else RunResult(r, "", 0)


# ---- parsers ---------------------------------------------------------------------

@pytest.mark.parametrize("entry,num", [("example os", "0000"), ("Example USB Stick", "000A"),
                                       ("Optical Drive", "0006"), ("Example Windows", "0001")])
def test_linux_entry_is_found_by_exact_description(entry, num):
    assert bootswitch.parse_efibootmgr(EFI, entry) == num
    short = "\n".join(ln.split("\t")[0] for ln in EFI.splitlines())   # older versions: no device path
    assert bootswitch.parse_efibootmgr(short, entry) == num


@pytest.mark.parametrize("entry", ["example", "Example OS", "os", "sleeping os", "HD(2,GPT", ""])
def test_linux_entry_must_match_exactly_and_be_active(entry):
    with pytest.raises(BootEntryError, match="no active boot entry"):
        bootswitch.parse_efibootmgr(EFI, entry)


def test_linux_duplicate_entries_are_refused():
    with pytest.raises(BootEntryError, match="2 boot entries"):
        bootswitch.parse_efibootmgr(EFI + "Boot0007* example os\tHD(9)\n", "example os")


def test_windows_entry_is_found_by_exact_description():
    assert bootswitch.parse_bcd_firmware(BCD, "example os") == GUID_A
    assert bootswitch.parse_bcd_firmware(BCD, "Example USB Stick") == GUID_B
    assert bootswitch.parse_bcd_firmware(BCD.replace("\r\n", "\n"), "example os") == GUID_A


@pytest.mark.parametrize("entry", ["example", "Example OS", "Windows Boot Manager", "partition=S:", ""])
def test_windows_entry_must_match_exactly_and_have_a_guid(entry):
    with pytest.raises(BootEntryError, match="no boot entry"):
        bootswitch.parse_bcd_firmware(BCD, entry)


def test_windows_duplicate_entries_are_refused():
    with pytest.raises(BootEntryError, match="2 boot entries"):
        bootswitch.parse_bcd_firmware(BCD.replace("Example USB Stick", "example os"), "example os")


# ---- commands --------------------------------------------------------------------

async def test_linux_find_set_verify_and_clear():
    run = Run({"efibootmgr": "BootNext: 000A\n" + EFI})
    ref = await bootswitch.find_entry(run, linux(), "Example USB Stick")
    await bootswitch.set_once(run, linux(), ref)
    assert await bootswitch.clear(run, linux())
    assert run.cmds == ["efibootmgr", "efibootmgr -n 000A", "efibootmgr", "efibootmgr -N"]


@pytest.mark.parametrize("after", [EFI, "BootNext: 0001\n" + EFI, "BootNext: 000A1\n", RunResult("", "boom", 1)])
async def test_linux_set_fails_unless_verified(after):
    with pytest.raises(BootEntryError):
        await bootswitch.set_once(Run({"efibootmgr": after}), linux(), "000A")


async def test_windows_find_set_verify_and_clear():
    enum_fw = "bcdedit /enum '{fwbootmgr}'"
    run = Run({"bcdedit /enum firmware": BCD,
               enum_fw: f"identifier              {{fwbootmgr}}\r\nbootsequence            {GUID_A.upper()}\r\n"})
    ref = await bootswitch.find_entry(run, windows(), "example os")
    await bootswitch.set_once(run, windows(), ref)
    assert await bootswitch.clear(run, windows())
    assert run.cmds == ["bcdedit /enum firmware", f"bcdedit /set '{{fwbootmgr}}' bootsequence '{GUID_A}'",
                        enum_fw, "bcdedit /deletevalue '{fwbootmgr}' bootsequence"]


@pytest.mark.parametrize("after", [
    BCD,                                                   # listed in displayorder only
    f"bootsequence            {GUID_B}\r\n                        {GUID_A}\r\n", RunResult("", "denied", 1)])
async def test_windows_set_fails_unless_verified(after):
    with pytest.raises(BootEntryError):
        await bootswitch.set_once(Run({"bcdedit /enum '{fwbootmgr}'": after}), windows(), GUID_A)


async def test_failed_commands_and_unsafe_refs():
    bad = RunResult("", "efibootmgr: EFI variables are not supported", 2)
    with pytest.raises(BootEntryError, match="not supported"):
        await bootswitch.find_entry(Run({"efibootmgr": bad}), linux(), "example os")
    run = Run({"efibootmgr -n 0001": bad})
    with pytest.raises(BootEntryError, match="not supported"):
        await bootswitch.set_once(run, linux(), "0001")
    assert run.cmds == ["efibootmgr -n 0001"]
    for dev, ref in ((linux(), "1; reboot"), (linux(), "00011"), (windows(), "{bootmgr}"), (windows(), "0001")):
        run = Run({})
        with pytest.raises(BootEntryError):
            await bootswitch.set_once(run, dev, ref)
        assert run.cmds == []
