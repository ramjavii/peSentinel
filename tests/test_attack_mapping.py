from __future__ import annotations

from pesentinel.core.verdict import SignalResult
from pesentinel.protection.types import Verdict
from pesentinel.signals.attack_mapping import map_techniques
from pesentinel.signals.pe_heuristics import normalize_api_name


def test_normalize_api_name() -> None:
    assert normalize_api_name("InternetOpenA") == "InternetOpen"
    assert normalize_api_name("RegSetValueExW") == "RegSetValueEx"
    assert normalize_api_name("WinExec") == "WinExec"
    assert normalize_api_name("GetProcAddress") == "GetProcAddress"


def test_maps_imports_iocs_and_yara() -> None:
    heur = SignalResult(
        "pe_heuristics",
        Verdict.MALICIOUS,
        0.9,
        [],
        details={
            "imports": {"kernel32.dll": ["WriteProcessMemory", "IsDebuggerPresent"]},
            "packer_detected": "UPX",
        },
    )
    ioc = SignalResult(
        "strings_ioc",
        Verdict.SUSPICIOUS,
        0.5,
        [],
        details={
            "persistence": True,
            "urls": [],
            "commands": [
                {"command": "powershell -enc AAA", "meaning": "encoded PowerShell"}
            ],
        },
    )
    yr = SignalResult(
        "yara_signatures",
        Verdict.MALICIOUS,
        0.85,
        [],
        details={"matches": [{"rule": "r", "attack": "T1490"}]},
    )
    ids = {t["id"] for t in map_techniques([heur, ioc, yr])}
    assert {"T1055", "T1622", "T1027.002", "T1547.001", "T1059.001", "T1490"} <= ids


def test_no_techniques_for_clean_results() -> None:
    r = SignalResult("pe_heuristics", Verdict.BENIGN, 0.5, [], details={"imports": {}})
    assert map_techniques([r]) == []
