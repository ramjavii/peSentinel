from __future__ import annotations

from dataclasses import asdict, dataclass

from pesentinel.core.verdict import SignalResult
from pesentinel.signals.pe_heuristics import normalize_api_name


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str
    tactic: str


_T = Technique
TECHNIQUES: dict[str, Technique] = {
    t.id: t
    for t in [
        _T("T1055", "Process Injection", "Defense Evasion / Privilege Escalation"),
        _T("T1055.004", "Asynchronous Procedure Call", "Defense Evasion"),
        _T("T1055.012", "Process Hollowing", "Defense Evasion"),
        _T("T1027.002", "Software Packing", "Defense Evasion"),
        _T("T1622", "Debugger Evasion", "Defense Evasion / Discovery"),
        _T("T1105", "Ingress Tool Transfer", "Command and Control"),
        _T("T1071.001", "Web Protocols", "Command and Control"),
        _T("T1095", "Non-Application Layer Protocol", "Command and Control"),
        _T("T1486", "Data Encrypted for Impact", "Impact"),
        _T("T1490", "Inhibit System Recovery", "Impact"),
        _T("T1056.001", "Keylogging", "Collection"),
        _T("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
        _T("T1543.003", "Windows Service", "Persistence"),
        _T("T1053.005", "Scheduled Task", "Execution / Persistence"),
        _T("T1059.001", "PowerShell", "Execution"),
        _T("T1059.003", "Windows Command Shell", "Execution"),
        _T("T1134", "Access Token Manipulation", "Privilege Escalation"),
        _T("T1136.001", "Create Local Account", "Persistence"),
        _T("T1112", "Modify Registry", "Defense Evasion"),
    ]
}

# Win32 API (A/W suffix stripped) -> technique id
_API_TECHNIQUES: dict[str, str] = {
    "VirtualAllocEx": "T1055",
    "WriteProcessMemory": "T1055",
    "CreateRemoteThread": "T1055",
    "QueueUserAPC": "T1055.004",
    "NtUnmapViewOfSection": "T1055.012",
    "IsDebuggerPresent": "T1622",
    "CheckRemoteDebuggerPresent": "T1622",
    "URLDownloadToFile": "T1105",
    "InternetOpen": "T1071.001",
    "InternetOpenUrl": "T1071.001",
    "HttpSendRequest": "T1071.001",
    "WSAStartup": "T1095",
    "CryptAcquireContext": "T1486",
    "CryptEncrypt": "T1486",
    "BCryptOpenAlgorithmProvider": "T1486",
    "BCryptEncrypt": "T1486",
    "SetWindowsHookEx": "T1056.001",
    "GetAsyncKeyState": "T1056.001",
    "CreateService": "T1543.003",
    "AdjustTokenPrivileges": "T1134",
    "RegSetValueEx": "T1112",
    "WinExec": "T1059.003",
}

# IOC command meaning (from strings_ioc) -> technique id
_COMMAND_TECHNIQUES: dict[str, str] = {
    "encoded PowerShell": "T1059.001",
    "hidden PowerShell window": "T1059.001",
    "shadow copy deletion": "T1490",
    "boot configuration tampering": "T1490",
    "scheduled task creation": "T1053.005",
    "command shell execution": "T1059.003",
    "local account creation": "T1136.001",
    "registry modification": "T1112",
    "download via certutil": "T1105",
    "ransom note text": "T1486",
}


class _Collector:
    def __init__(self) -> None:
        self.found: dict[str, list[str]] = {}

    def add(self, tid: str, why: str) -> None:
        if tid not in TECHNIQUES:
            return
        bucket = self.found.setdefault(tid, [])
        if why not in bucket:
            bucket.append(why)


def _from_heuristics(c: _Collector, r: SignalResult) -> None:
    imports = r.details.get("imports", {})
    for dll, funcs in imports.items():
        for f in funcs:
            tid = _API_TECHNIQUES.get(normalize_api_name(f))
            if tid:
                c.add(tid, f"{f} ({dll})")
    packer = r.details.get("packer_detected", "none")
    if packer and packer != "none":
        c.add("T1027.002", f"packer={packer}")


def _from_iocs(c: _Collector, r: SignalResult) -> None:
    d = r.details
    if d.get("persistence"):
        c.add("T1547.001", "Run/RunOnce registry key in strings")
    for url in d.get("urls", [])[:3]:
        c.add("T1071.001", f"URL {url}")
    for cmd in d.get("commands", []):
        tid = _COMMAND_TECHNIQUES.get(cmd.get("meaning", ""))
        if tid:
            c.add(tid, f'"{cmd.get("command", "")[:80]}"')


def _from_yara(c: _Collector, r: SignalResult) -> None:
    for m in r.details.get("matches", []):
        for tid in str(m.get("attack", "")).split(","):
            if tid.strip():
                c.add(tid.strip(), f"YARA rule {m.get('rule')}")


_HANDLERS = {
    "pe_heuristics": _from_heuristics,
    "strings_ioc": _from_iocs,
    "yara_signatures": _from_yara,
}


def map_techniques(results: list[SignalResult]) -> list[dict[str, str]]:
    """Map signal evidence to MITRE ATT&CK techniques.

    Returns one entry per technique with its id, name, tactic and a
    short, human-readable list of the evidence that triggered it.
    """
    c = _Collector()
    for r in results:
        handler = _HANDLERS.get(r.signal_name)
        if handler is not None:
            handler(c, r)
    out: list[dict[str, str]] = []
    for tid in sorted(c.found):
        entry = {k: str(v) for k, v in asdict(TECHNIQUES[tid]).items()}
        entry["evidence"] = "; ".join(c.found[tid][:4])
        out.append(entry)
    return out
