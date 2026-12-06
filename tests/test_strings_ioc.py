from __future__ import annotations

from pathlib import Path

from pesentinel.protection.kernel import ProtectionKernel
from pesentinel.protection.types import Right, Verdict
from pesentinel.signals.strings_ioc import StringsIOCSignal, extract_strings, find_iocs


def _kernel() -> ProtectionKernel:
    k = ProtectionKernel()
    ProtectionKernel._instance = k
    k.grant("ioc_signal", "sample_file", Right.READ)
    return k


def test_extract_ascii_and_utf16() -> None:
    data = (
        b"\x00\x01hello world\x00\x00\x00"
        + "wide string".encode("utf-16le")
        + b"\x00\x00"
    )
    found = extract_strings(data)
    assert "hello world" in found
    assert "wide string" in found


def test_find_iocs_categories() -> None:
    rep = find_iocs(
        [
            "connect to http://evil.example/x.bin now",
            "203.0.113.9",
            "version 1.0.0.0",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "vssadmin delete shadows /all",
        ]
    )
    assert rep.urls == ["http://evil.example/x.bin"]
    assert rep.ips == ["203.0.113.9"]
    assert rep.persistence
    assert rep.commands[0]["meaning"] == "shadow copy deletion"


def test_signal_benign_on_plain_text(tmp_path: Path) -> None:
    p = tmp_path / "a.bin"
    p.write_bytes(b"just some harmless text in a file")
    k = _kernel()
    sig = StringsIOCSignal(k)
    with k.enter_domain("ioc_signal"):
        r = sig.analyze(p)
    assert r.verdict == Verdict.BENIGN
    assert r.details["strings_total"] >= 1


def test_signal_flags_indicators(tmp_path: Path) -> None:
    p = tmp_path / "b.bin"
    p.write_bytes(
        b"http://c2.example/a\x00schtasks /create /tn x\x00"
        b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
    )
    k = _kernel()
    sig = StringsIOCSignal(k)
    with k.enter_domain("ioc_signal"):
        r = sig.analyze(p)
    assert r.verdict == Verdict.MALICIOUS
    assert "persistence_key" in r.evidence
