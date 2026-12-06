"""Synthetic, harmless demo samples.

Each sample is a valid PE whose code is a single ``ret``. They carry
the *artefacts* malware analysts look for (imports, strings, packer
sections, manifests) so every peSentinel signal has something to show,
but none of them can do anything when run.
"""

from __future__ import annotations

import random
from pathlib import Path

from pesentinel.demo.pe_builder import (
    SCN_CODE,
    SCN_DATA,
    SCN_PACKED,
    SCN_RDATA,
    PESpec,
    Section,
    build_pe,
    manifest_xml,
)

_BANNER = (
    b"peSentinel synthetic demo sample - harmless, contains no malicious code.\x00"
)


def _strings(*items: str) -> bytes:
    return _BANNER + b"".join(s.encode() + b"\x00" for s in items)


def _random_bytes(seed: int, n: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(n))


def hello_console() -> PESpec:
    return PESpec(
        sections=[
            Section(".text", b"\x55\x89\xe5\x31\xc0\x5d\xc3" + b"\x90" * 64, SCN_CODE),
            Section(".rdata", _strings("Hello from peSentinel!", "Press any key")),
            Section(".data", b"\x00" * 64, SCN_DATA),
        ],
        imports={
            "KERNEL32.dll": ["GetStdHandle", "WriteConsoleA", "ExitProcess"],
            "USER32.dll": ["MessageBoxA"],
        },
        manifest=manifest_xml("asInvoker"),
    )


def packed_loader() -> PESpec:
    return PESpec(
        sections=[
            Section("UPX0", b"", SCN_PACKED, virtual_size=0x8000),
            Section("UPX1", _random_bytes(7, 12 * 1024), SCN_PACKED),
            Section(".rsrc0", _strings("UPX!"), SCN_RDATA),
        ],
        imports={
            "KERNEL32.dll": [
                "LoadLibraryA",
                "GetProcAddress",
                "VirtualProtect",
                "IsDebuggerPresent",
            ],
        },
        subsystem=2,
        dll_characteristics=0,
    )


def injector_dropper() -> PESpec:
    return PESpec(
        sections=[
            Section(".text", b"\xc3" + b"\xcc" * 255, SCN_CODE),
            Section(
                ".rdata",
                _strings(
                    "http://updates.example-cdn.test/stage2.bin",
                    "203.0.113.45",
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "cmd.exe /c start %TEMP%\\svch0st.exe",
                    "schtasks /create /sc onlogon /tn Updater /tr %TEMP%\\u.exe",
                ),
            ),
            Section(".crypt", _random_bytes(11, 6 * 1024), SCN_DATA),
        ],
        imports={
            "KERNEL32.dll": [
                "OpenProcess",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "IsDebuggerPresent",
            ],
            "ADVAPI32.dll": ["RegSetValueExA", "AdjustTokenPrivileges"],
            "urlmon.dll": ["URLDownloadToFileA"],
            "WININET.dll": ["InternetOpenA", "InternetOpenUrlA"],
        },
        manifest=manifest_xml("requireAdministrator"),
        subsystem=2,
    )


def ransom_marker() -> PESpec:
    return PESpec(
        sections=[
            Section(".text", b"\xc3" + b"\x90" * 127, SCN_CODE),
            Section(
                ".rdata",
                _strings(
                    "PESENTINEL_TEST_MALWARE_MARKER",
                    "vssadmin delete shadows /all /quiet",
                    "powershell -w hidden -enc SQBFAFgA",
                    "YOUR FILES HAVE BEEN ENCRYPTED (demo text)",
                    "bc1qdemo0address0for0pesentinel0tests0xyz",
                ),
            ),
        ],
        imports={
            "KERNEL32.dll": ["FindFirstFileW", "FindNextFileW", "DeleteFileW"],
            "ADVAPI32.dll": ["CryptAcquireContextW", "CryptEncrypt"],
        },
        manifest=manifest_xml("highestAvailable"),
    )


DEMO_SAMPLES = {
    "hello_console.exe": hello_console,
    "packed_loader.exe": packed_loader,
    "injector_dropper.exe": injector_dropper,
    "ransom_marker.exe": ransom_marker,
}


def build_demo_samples(out_dir: Path) -> list[Path]:
    """Write all demo samples into ``out_dir`` and return their paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, factory in DEMO_SAMPLES.items():
        p = out_dir / name
        p.write_bytes(build_pe(factory()))
        paths.append(p)
    return paths
