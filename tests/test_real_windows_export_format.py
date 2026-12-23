"""Every tool that reads Windows event XML must read what Windows really
writes: the 2004/08/events/event namespace, with a root element (Event
Viewer, `wevtutil /e:Events`) and without one (plain `wevtutil qe /f:xml`).

Three tools used an invented namespace, and their own fixtures repeated the
mistake, so the tests were green while real exports were unreadable (a real
DCSync event ended in "0 findings"). A PowerShell redirect writes UTF-16."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1] / "tools"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"

# tool -> (option, event id, channel, provider, data)
CASES = {
    "win_persist_triage": ("--log", 4698, "Security", "Microsoft-Windows-Security-Auditing",
                           {"SubjectUserName": "a", "TaskName": "\\x", "TaskContent": "<Task/>"}),
    "dcsync_triage": ("--log", 4662, "Security", "Microsoft-Windows-Security-Auditing",
                      {"SubjectUserName": "a", "AccessMask": "0x100", "Properties": "x"}),
    "account_manip_triage": ("--log", 4720, "Security", "Microsoft-Windows-Security-Auditing",
                             {"SubjectUserName": "a", "TargetUserName": "b"}),
    "win_auth_triage": ("--log", 4624, "Security", "Microsoft-Windows-Security-Auditing",
                        {"TargetUserName": "a", "LogonType": "3", "IpAddress": "10.0.0.1"}),
    "win_logon_triage": ("--log", 4624, "Security", "Microsoft-Windows-Security-Auditing",
                         {"TargetUserName": "a", "LogonType": "3", "IpAddress": "10.0.0.1"}),
    "kerberos_log_triage": ("--log", 4768, "Security", "Microsoft-Windows-Security-Auditing",
                            {"TargetUserName": "a", "TicketEncryptionType": "0x12", "IpAddress": "10.0.0.1"}),
    "sysmon_triage": ("--log", 1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon",
                      {"Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad", "ParentImage": "C:\\x.exe"}),
    "ps_scriptlog_triage": ("--log", 4104, "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell",
                            {"ScriptBlockText": "Get-Date", "MessageNumber": "1", "MessageTotal": "1"}),
    "lolbin_scan": ("--log", 1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon",
                    {"Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad"}),
    "dcom_lateral_scan": ("--log", 1, "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon",
                          {"Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad", "ParentImage": "C:\\x.exe"}),
}


def _event(eid, channel, provider, data):
    rows = "".join(f"<Data Name='{k}'>{v.replace('<', '&lt;')}</Data>" for k, v in data.items())
    return (f"<Event xmlns='{NS}'><System><Provider Name='{provider}' Guid='{{0}}'/><EventID>{eid}</EventID>"
            "<Version>0</Version><TimeCreated SystemTime='2026-12-23T09:36:37.2461000Z'/>"
            f"<Channel>{channel}</Channel><Computer>pc1</Computer><Security/></System><EventData>{rows}</EventData></Event>")


@pytest.mark.parametrize("shape", ["with-root", "wevtutil-plain", "powershell-utf16"])
@pytest.mark.parametrize("tool", sorted(CASES))
def test_tool_reads_a_real_export(tmp_path, tool, shape):
    flag, eid, channel, provider, data = CASES[tool]
    ev = _event(eid, channel, provider, data)
    p = tmp_path / "export.xml"
    p.write_text(f"<Events>{ev}{ev}</Events>" if shape == "with-root" else ev + "\n" + ev + "\n",
                 encoding="utf-16" if shape == "powershell-utf16" else "utf-8")
    r = subprocess.run([sys.executable, str(TOOLS / f"{tool}.py"), flag, str(p)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60)
    assert r.returncode in (0, 1), f"{tool} cannot read a real export: {r.stderr.strip()[-300:]}"


WINDOWS_TEXT_TOOLS = (
    "win_auth_triage win_logon_triage sysmon_triage kerberos_log_triage lolbin_scan exploit_behavior_hunt "
    "systeminfo_triage whoami_priv_triage unquoted_service_path_triage win_audit_coverage applocker_policy_audit "
    "defender_tamper_triage rdp_enable_triage hidden_account_triage script_assoc_audit usb_device_triage").split()


def test_windows_text_decodes_what_windows_writes(tmp_path):
    sys.path.insert(0, str(TOOLS))
    from _triage import windows_text
    want = "[HKLM\\Söft]\n\"a\"=dword:1\n"
    raw = want.replace("\n", "\r\n")
    for i, data in enumerate((raw.encode("utf-16"), b"\xfe\xff" + raw.encode("utf-16-be"), raw.encode("utf-16-le"),
                              raw.encode("utf-8"), raw.encode("utf-8-sig"))):
        p = tmp_path / f"{i}.reg"
        p.write_bytes(data)
        assert windows_text(p) == want, i


@pytest.mark.parametrize("tool", WINDOWS_TEXT_TOOLS)
def test_no_tool_assumes_utf8_for_windows_text(tool):
    src = (TOOLS / f"{tool}.py").read_text(encoding="utf-8")
    assert "windows_text(" in src
    assert '.read_text(encoding="utf-8"' not in src, "reg export and PowerShell write UTF-16"
