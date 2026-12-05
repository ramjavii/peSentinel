"""Tiny PE32 writer used to build *harmless* demo samples.

The executables it produces are structurally valid (pefile and Windows
loaders can parse them) but their only code is a single ``ret``
instruction. They exist so peSentinel can be demonstrated and tested
without ever touching real malware.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
IMAGE_BASE = 0x400000

SCN_CODE = 0x60000020  # CODE | EXECUTE | READ
SCN_RDATA = 0x40000040  # INITIALIZED_DATA | READ
SCN_DATA = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
SCN_PACKED = 0xE0000060  # CODE | DATA | RWX (typical for packer stubs)

RT_MANIFEST = 24


def _align(value: int, to: int) -> int:
    return (value + to - 1) // to * to


@dataclass
class Section:
    name: str
    data: bytes
    characteristics: int = SCN_RDATA
    virtual_size: int = 0  # 0 -> len(data)


@dataclass
class PESpec:
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    manifest: str | None = None
    subsystem: int = 3  # CONSOLE
    dll_characteristics: int = 0x4140  # DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER
    timestamp: int = 0x65A1B2C3


def _import_blob(imports: dict[str, list[str]], base_rva: int) -> tuple[bytes, int]:
    """Build an import directory placed at ``base_rva``.

    Layout: descriptors | per-dll ILT | per-dll IAT | names. Returns the
    blob and the size of the descriptor table.
    """
    dlls = list(imports)
    desc_size = 20 * (len(dlls) + 1)
    thunk_sizes = [4 * (len(imports[d]) + 1) for d in dlls]
    ilt_off = desc_size
    iat_off = ilt_off + sum(thunk_sizes)
    names_off = iat_off + sum(thunk_sizes)

    names = bytearray()
    dll_name_rva: list[int] = []
    hint_rvas: list[list[int]] = []
    for d in dlls:
        dll_name_rva.append(base_rva + names_off + len(names))
        names += d.encode() + b"\x00"
        if len(names) % 2:
            names += b"\x00"
        rvas = []
        for fn in imports[d]:
            rvas.append(base_rva + names_off + len(names))
            names += struct.pack("<H", 0) + fn.encode() + b"\x00"
            if len(names) % 2:
                names += b"\x00"
        hint_rvas.append(rvas)

    descs = bytearray()
    thunks = bytearray()
    cursor = 0
    for i, _ in enumerate(dlls):
        ilt_rva = base_rva + ilt_off + cursor
        iat_rva = base_rva + iat_off + cursor
        descs += struct.pack("<IIIII", ilt_rva, 0, 0, dll_name_rva[i], iat_rva)
        thunks += b"".join(struct.pack("<I", r) for r in hint_rvas[i]) + b"\0" * 4
        cursor += thunk_sizes[i]
    descs += b"\x00" * 20
    blob = bytes(descs) + bytes(thunks) + bytes(thunks) + bytes(names)
    return blob, desc_size


def _resource_blob(manifest: bytes, base_rva: int) -> bytes:
    """Three-level resource tree holding a single RT_MANIFEST entry."""

    def directory(entry_id: int, target: int) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack(
            "<II", entry_id, target
        )

    lvl1, lvl2, lvl3, data_entry = 0, 24, 48, 72
    payload = data_entry + 16
    blob = (
        directory(RT_MANIFEST, 0x80000000 | lvl2)
        + directory(1, 0x80000000 | lvl3)
        + directory(0x409, data_entry)
        + struct.pack("<IIII", base_rva + payload, len(manifest), 0, 0)
        + manifest
    )
    assert lvl1 == 0
    return blob


def manifest_xml(level: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
        '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security>'
        f'<requestedPrivileges><requestedExecutionLevel level="{level}" '
        'uiAccess="false"/></requestedPrivileges></security></trustInfo>'
        "</assembly>"
    )


def build_pe(spec: PESpec) -> bytes:
    """Serialise ``spec`` into PE32 bytes."""
    sections = list(spec.sections)
    if not any(s.characteristics & 0x20 for s in sections):
        sections.insert(0, Section(".text", b"\xc3", SCN_CODE))

    n_extra = int(bool(spec.imports)) + int(spec.manifest is not None)
    headers_size = _align(0x40 + 4 + 20 + 224 + 40 * (len(sections) + n_extra), 0x200)

    # Assign RVAs to the user sections first, then imports/resources.
    rva = SECT_ALIGN
    placed: list[tuple[Section, int]] = []
    for s in sections:
        placed.append((s, rva))
        rva += _align(max(s.virtual_size, len(s.data), 1), SECT_ALIGN)

    data_dirs = [(0, 0)] * 16
    if spec.imports:
        blob, desc_size = _import_blob(spec.imports, rva)
        data_dirs[1] = (rva, desc_size)
        placed.append((Section(".idata", blob, SCN_DATA), rva))
        rva += _align(len(blob), SECT_ALIGN)
    if spec.manifest is not None:
        blob = _resource_blob(spec.manifest.encode(), rva)
        data_dirs[2] = (rva, len(blob))
        placed.append((Section(".rsrc", blob, SCN_RDATA), rva))
        rva += _align(len(blob), SECT_ALIGN)
    size_of_image = rva

    code_rva = next(r for s, r in placed if s.characteristics & 0x20)
    code_size = sum(
        _align(len(s.data), FILE_ALIGN) for s, _ in placed if s.characteristics & 0x20
    )
    init_size = sum(
        _align(len(s.data), FILE_ALIGN)
        for s, _ in placed
        if not s.characteristics & 0x20
    )

    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    file_header = struct.pack(
        "<HHIIIHH", 0x14C, len(placed), spec.timestamp, 0, 0, 224, 0x0102
    )
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B,
        14,
        0,
        code_size,
        init_size,
        0,
        code_rva,
        code_rva,
        SECT_ALIGN,
        IMAGE_BASE,
        SECT_ALIGN,
        FILE_ALIGN,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        headers_size,
        0,
        spec.subsystem,
        spec.dll_characteristics,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    opt += b"".join(struct.pack("<II", a, b) for a, b in data_dirs)

    sect_headers = b""
    body = b""
    raw_ptr = headers_size
    for s, srva in placed:
        raw = s.data + b"\x00" * (_align(len(s.data), FILE_ALIGN) - len(s.data))
        vsize = max(s.virtual_size, len(s.data))
        sect_headers += struct.pack(
            "<8sIIIIIIHHI",
            s.name.encode()[:8],
            vsize,
            srva,
            len(raw),
            raw_ptr if raw else 0,
            0,
            0,
            0,
            0,
            s.characteristics,
        )
        body += raw
        raw_ptr += len(raw)

    header = dos + b"PE\x00\x00" + file_header + opt + sect_headers
    header += b"\x00" * (headers_size - len(header))
    return header + body
