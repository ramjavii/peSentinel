from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from pesentinel.core.verdict import SignalResult
from pesentinel.protection.kernel import ProtectionKernel
from pesentinel.protection.policy_bindings import requires_capability
from pesentinel.protection.types import Right, Verdict

_MIN_STRING_LEN = 5
_MAX_BYTES = 32 * 1024 * 1024  # don't slurp more than 32 MiB of a sample
_MAX_PER_KIND = 25

_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_STRING_LEN)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % _MIN_STRING_LEN)

_URL_RE = re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9.\-_~:/?#\[\]@!$&'()*+,;=%]+")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)?\\?(?:Software|SYSTEM)\\[A-Za-z0-9_\\ .-]+",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")

# Command lines / phrases that are rarely benign inside an executable.
_SUSPICIOUS_COMMANDS = {
    "powershell -enc": "encoded PowerShell",
    "powershell -w hidden": "hidden PowerShell window",
    "vssadmin delete shadows": "shadow copy deletion",
    "wmic shadowcopy delete": "shadow copy deletion",
    "bcdedit /set": "boot configuration tampering",
    "schtasks /create": "scheduled task creation",
    "cmd.exe /c": "command shell execution",
    "net user /add": "local account creation",
    "reg add": "registry modification",
    "certutil -urlcache": "download via certutil",
    "your files have been encrypted": "ransom note text",
}
_PERSISTENCE_KEYS = ("currentversion\\run", "currentversion\\runonce", "\\services\\")


@dataclass(slots=True)
class IOCReport:
    """Indicators of compromise pulled out of a sample's strings."""

    strings_total: int = 0
    urls: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    crypto_wallets: list[str] = field(default_factory=list)
    commands: list[dict[str, str]] = field(default_factory=list)
    persistence: bool = False


def extract_strings(data: bytes) -> list[str]:
    """Return printable ASCII and UTF-16LE strings, like ``strings(1)``."""
    found = [m.group().decode("ascii") for m in _ASCII_RE.finditer(data)]
    found += [
        m.group().decode("utf-16le", errors="ignore") for m in _UTF16_RE.finditer(data)
    ]
    return found


def _add(bucket: list[str], value: str) -> None:
    if value not in bucket and len(bucket) < _MAX_PER_KIND:
        bucket.append(value)


def _ip_is_noise(ip: str) -> bool:
    # Version strings like 1.0.0.0 look like IPs; skip the obvious ones.
    first = int(ip.split(".", 1)[0])
    return first == 0 or ip.endswith(".0.0") or ip.startswith("255.")


def find_iocs(strings: list[str]) -> IOCReport:
    rep = IOCReport(strings_total=len(strings))
    for s in strings:
        low = s.lower()
        for m in _URL_RE.finditer(s):
            _add(rep.urls, m.group().rstrip(".,;'\")"))
        for m in _IPV4_RE.finditer(s):
            if not _ip_is_noise(m.group()):
                _add(rep.ips, m.group())
        for m in _REGISTRY_RE.finditer(s):
            key = m.group()
            _add(rep.registry_keys, key)
            if any(p in key.lower() for p in _PERSISTENCE_KEYS):
                rep.persistence = True
        for m in _EMAIL_RE.finditer(s):
            _add(rep.emails, m.group())
        for m in _BTC_RE.finditer(s):
            if any(c.isdigit() for c in m.group()):
                _add(rep.crypto_wallets, m.group())
        for needle, label in _SUSPICIOUS_COMMANDS.items():
            if needle in low:
                entry = {"command": s.strip()[:160], "meaning": label}
                if entry not in rep.commands and len(rep.commands) < _MAX_PER_KIND:
                    rep.commands.append(entry)
    return rep


def _score(rep: IOCReport) -> int:
    score = 0
    score += 2 if rep.urls else 0
    score += 1 if rep.ips else 0
    score += 2 if rep.persistence else 0
    score += 2 * len({c["meaning"] for c in rep.commands})
    score += 2 if rep.crypto_wallets else 0
    return score


class StringsIOCSignal:
    """Indicator-of-compromise signal (Ch.15 §6.3, anomaly detection).

    Extracts printable strings from the sample, like the classic
    ``strings`` tool, and looks for network indicators (URLs, IPs),
    persistence locations (Run keys, services), ransom/crypto artefacts
    and suspicious command lines. Runs in the least-privilege
    ``ioc_signal`` domain: READ on the sample and nothing else.
    """

    name = "strings_ioc"
    domain = "ioc_signal"

    def __init__(self, kernel: ProtectionKernel) -> None:
        self._kernel = kernel

    def analyze(self, path: Path) -> SignalResult:
        rep = find_iocs(extract_strings(self._read(path)))
        score = _score(rep)
        evidence: list[str] = []
        if rep.urls:
            evidence.append(f"urls={len(rep.urls)}")
        if rep.ips:
            evidence.append(f"ips={len(rep.ips)}")
        if rep.persistence:
            evidence.append("persistence_key")
        if rep.commands:
            evidence.append(f"commands={len(rep.commands)}")
        if rep.crypto_wallets:
            evidence.append(f"wallets={len(rep.crypto_wallets)}")

        if score >= 6:
            verdict, confidence = Verdict.MALICIOUS, min(0.5 + score * 0.04, 0.85)
            reason = "many high-risk indicators in strings"
        elif score >= 2:
            verdict, confidence = Verdict.SUSPICIOUS, min(0.3 + score * 0.08, 0.7)
            reason = "indicators of compromise found in strings"
        else:
            verdict, confidence = Verdict.BENIGN, 0.4
            reason = "no notable indicators in strings"
        return SignalResult(
            signal_name=self.name,
            verdict=verdict,
            confidence=confidence,
            evidence=evidence,
            reason=reason,
            details={**asdict(rep), "ioc_score": score},
        )

    @requires_capability("sample_file", Right.READ)
    def _read(self, path: Path) -> bytes:
        with open(path, "rb") as fh:
            return fh.read(_MAX_BYTES)
