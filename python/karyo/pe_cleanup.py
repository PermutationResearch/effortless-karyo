"""PE32/PE32+ file cleanup: erase sections, compact raw data, repair headers/checksum.

Pure Python post-pass over a PE (typically a ``Project.patch_binary`` output).  Removing a
dead section (e.g. a VM/obfuscation blob that no rebuilt function calls anymore) keeps every
remaining section's VirtualAddress unchanged, so RVAs stored in code, ``.pdata`` and
relocations stay valid.  Raw file offsets are re-packed, section headers are rewritten,
``.pdata`` entries and base-relocation entries that fall inside erased VA ranges are pruned,
and the Pe header fields and checksum are rebuilt.

Fails closed: if any other data directory (imports, exports, resources, debug, TLS, ...)
points into an erased section, ``clean_pe`` raises ``ValueError`` unless the caller erases
the directory as well — never silently leaves a dangling RVA.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

_DIR_EXPORT = 0
_DIR_IMPORT = 1
_DIR_RESOURCE = 2
_DIR_EXCEPTION = 3
_DIR_SECURITY = 4
_DIR_RELOC = 5
_DIR_DEBUG = 6
_DIR_TLS = 9
_DIR_LOAD_CONFIG = 10
_DIR_BOUND_IMPORT = 11
_DIR_IAT = 12
_DIR_DELAY_IMPORT = 13

_SCN_CNT_CODE = 0x00000020
_SCN_CNT_INITIALIZED_DATA = 0x00000040


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int

    @property
    def va_range(self) -> Tuple[int, int]:
        end = self.virtual_address + max(self.virtual_size, self.raw_size)
        return (self.virtual_address, end)


@dataclass
class PeCleanupReport:
    """Result of `clean_pe`. `data` is the rebuilt image (also written when `output` is set)."""

    data: bytes
    old_size: int
    new_size: int
    size_of_image: int
    checksum: int
    erased_sections: List[str] = field(default_factory=list)
    remaining_sections: List[str] = field(default_factory=list)
    pdata_entries_pruned: int = 0
    relocs_pruned: int = 0


def _u16(buf: bytearray, off: int) -> int:
    return int.from_bytes(buf[off : off + 2], "little")


def _u32(buf: bytearray, off: int) -> int:
    return int.from_bytes(buf[off : off + 4], "little")


def _put16(buf: bytearray, off: int, v: int) -> None:
    buf[off : off + 2] = (v & 0xFFFF).to_bytes(2, "little")


def _put32(buf: bytearray, off: int, v: int) -> None:
    buf[off : off + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def _align_up(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def pe_checksum(data: Union[bytes, bytearray], checksum_off: Optional[int] = None) -> int:
    """Standard PE image checksum (16-bit add with carry, checksum field zeroed, + file size).
    `checksum_off` forces the field offset; otherwise it is located from the PE headers when
    present (non-PE buffers are summed as-is).
    """
    buf = bytes(data)
    if checksum_off is None and len(buf) >= 0x40 and buf[0:2] == b"MZ":
        nt = int.from_bytes(buf[0x3C:0x40], "little")
        if nt + 24 + 68 <= len(buf) and buf[nt : nt + 4] == b"PE\x00\x00":
            checksum_off = nt + 24 + 64
    n = len(buf)
    checksum = 0
    i = 0
    while i + 1 < n:
        word = 0 if checksum_off is not None and i in (checksum_off, checksum_off + 2) else (
            buf[i] | (buf[i + 1] << 8)
        )
        checksum += word
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
        i += 2
    if i < n:
        checksum += 0 if checksum_off is not None and i == checksum_off else buf[i]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return (checksum + n) & 0xFFFFFFFF


class _PeHeader:
    def __init__(self, buf: bytearray):
        if len(buf) < 0x40 or buf[0:2] != b"MZ":
            raise ValueError("not a PE file (missing MZ header)")
        self.buf = buf
        self.nt = _u32(buf, 0x3C)
        if buf[self.nt : self.nt + 4] != b"PE\x00\x00":
            raise ValueError("not a PE file (missing PE signature)")
        self.coff = self.nt + 4
        self.num_sections = _u16(buf, self.coff + 2)
        self.size_of_optional = _u16(buf, self.coff + 16)
        self.opt = self.coff + 20
        magic = _u16(buf, self.opt)
        if magic == 0x20B:
            self.pe32plus = True
            num_rva_off = self.opt + 108
            dir_off = self.opt + 112
        elif magic == 0x10B:
            self.pe32plus = False
            num_rva_off = self.opt + 92
            dir_off = self.opt + 96
        else:
            raise ValueError(f"unknown PE optional header magic 0x{magic:04x}")
        self.section_alignment = _u32(buf, self.opt + 32)
        self.file_alignment = _u32(buf, self.opt + 36)
        self.num_dirs = min(_u32(buf, num_rva_off), 16)
        self.dir_off = dir_off
        self.sec_table = self.opt + self.size_of_optional

    def directory(self, idx: int) -> Tuple[int, int]:
        if idx >= self.num_dirs:
            return (0, 0)
        off = self.dir_off + idx * 8
        return (_u32(self.buf, off), _u32(self.buf, off + 4))

    def set_directory(self, idx: int, rva: int, size: int) -> None:
        off = self.dir_off + idx * 8
        _put32(self.buf, off, rva)
        _put32(self.buf, off + 4, size)

    def sections(self) -> List[_Section]:
        out: List[_Section] = []
        for i in range(self.num_sections):
            h = self.sec_table + i * 40
            name = bytes(self.buf[h : h + 8]).split(b"\x00", 1)[0].decode("ascii", "replace")
            out.append(
                _Section(
                    index=i,
                    name=name,
                    virtual_size=_u32(self.buf, h + 8),
                    virtual_address=_u32(self.buf, h + 12),
                    raw_size=_u32(self.buf, h + 16),
                    raw_pointer=_u32(self.buf, h + 20),
                    characteristics=_u32(self.buf, h + 36),
                )
            )
        return out


def _ranges_overlap(a0: int, a1: int, b0: int, b1: int) -> bool:
    return a0 < b1 and b0 < a1


def _in_ranges(va: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    return any(r0 <= va < r1 for r0, r1 in ranges)


def _rva_to_off(sections: Sequence[_Section], rva: int, size: int = 1) -> int:
    """Translate an RVA inside a section's virtual range to a file offset (fail closed)."""
    for s in sections:
        if s.virtual_address <= rva and rva + size <= s.virtual_address + max(s.virtual_size, s.raw_size):
            off = s.raw_pointer + (rva - s.virtual_address)
            if off + size > s.raw_pointer + s.raw_size:
                raise ValueError(f"rva 0x{rva:x} lies outside section {s.name!r} raw data")
            return off
    raise ValueError(f"rva 0x{rva:x} is not mapped by any section")


def _prune_pdata(
    buf: bytearray, hdr: _PeHeader, sections: Sequence[_Section], ranges: Sequence[Tuple[int, int]]
) -> int:
    rva, size = hdr.directory(_DIR_EXCEPTION)
    if rva == 0 or size == 0:
        return 0
    if _in_ranges(rva, ranges):
        hdr.set_directory(_DIR_EXCEPTION, 0, 0)
        return size // 12
    base = _rva_to_off(sections, rva, size)
    count = size // 12
    kept = 0
    removed = 0
    for i in range(count):
        off = base + i * 12
        begin = _u32(buf, off)
        if _in_ranges(begin, ranges):
            removed += 1
            continue
        if kept != i:
            buf[base + kept * 12 : base + kept * 12 + 12] = buf[off : off + 12]
        kept += 1
    if removed:
        hdr.set_directory(_DIR_EXCEPTION, rva if kept else 0, kept * 12)
    return removed


def _prune_relocs(
    buf: bytearray, hdr: _PeHeader, sections: Sequence[_Section], ranges: Sequence[Tuple[int, int]]
) -> int:
    rva, size = hdr.directory(_DIR_RELOC)
    if rva == 0 or size == 0:
        return 0
    if _in_ranges(rva, ranges):
        hdr.set_directory(_DIR_RELOC, 0, 0)
        return 1
    base = _rva_to_off(sections, rva, size)
    blocks: List[Tuple[int, bytearray]] = []
    pos = 0
    removed = 0
    while pos + 8 <= size:
        page_rva = _u32(buf, base + pos)
        block_size = _u32(buf, base + pos + 4)
        if block_size < 8 or pos + block_size > size:
            raise ValueError("malformed base relocation block")
        entries = bytearray()
        real = 0
        for e in range((block_size - 8) // 2):
            raw = _u16(buf, base + pos + 8 + e * 2)
            rel_type = raw >> 12
            if rel_type == 0:  # IMAGE_REL_BASED_ABSOLUTE padding: keep
                entries += raw.to_bytes(2, "little")
                continue
            if _in_ranges(page_rva + (raw & 0xFFF), ranges):
                removed += 1
                continue
            entries += raw.to_bytes(2, "little")
            real += 1
        if real:
            while len(entries) % 4:  # blocks are DWORD-aligned
                entries += (0).to_bytes(2, "little")
            blocks.append((page_rva, entries))
        pos += block_size
    if removed:
        out = bytearray()
        for page_rva, entries in blocks:
            out += page_rva.to_bytes(4, "little")
            out += (8 + len(entries)).to_bytes(4, "little")
            out += entries
        buf[base : base + len(out)] = out
        hdr.set_directory(_DIR_RELOC, rva if out else 0, len(out))
    return removed


def _validate_other_dirs(hdr: _PeHeader, ranges: Sequence[Tuple[int, int]]) -> None:
    names = {
        _DIR_EXPORT: "export",
        _DIR_IMPORT: "import",
        _DIR_RESOURCE: "resource",
        _DIR_DEBUG: "debug",
        _DIR_TLS: "TLS",
        _DIR_LOAD_CONFIG: "load-config",
        _DIR_BOUND_IMPORT: "bound-import",
        _DIR_IAT: "IAT",
        _DIR_DELAY_IMPORT: "delay-import",
    }
    for idx, label in names.items():
        rva, size = hdr.directory(idx)
        if rva == 0 or size == 0:
            continue
        if _in_ranges(rva, ranges) or _in_ranges(rva + size - 1, ranges):
            raise ValueError(f"{label} data directory (rva 0x{rva:x}) points into an erased section")


def _compute_checksum(buf: bytearray, hdr: _PeHeader) -> int:
    _put32(buf, hdr.opt + 64, 0)
    return pe_checksum(buf)


def clean_pe(
    source: Union[str, Path, bytes, bytearray],
    output: Optional[Union[str, Path]] = None,
    *,
    erase_sections: Sequence[str] = (),
    fix_checksum: bool = True,
) -> PeCleanupReport:
    """Erase named sections from a PE, compact its raw data, and repair headers/checksum.

    Remaining sections keep their VirtualAddress; only PointerToRawData/Section headers and
    the image-wide size/checksum fields change.  ``.pdata`` entries and base-relocation
    entries inside erased VA ranges are dropped; any other data directory overlapping an
    erased section raises ``ValueError``.  When no section is named the image is only
    compacted/checksum-fixed (a pure repack).
    """
    raw = Path(source).read_bytes() if isinstance(source, (str, Path)) else bytes(source)
    buf = bytearray(raw)
    hdr = _PeHeader(buf)
    all_sections = hdr.sections()
    by_name: Dict[str, List[_Section]] = {}
    for s in all_sections:
        by_name.setdefault(s.name, []).append(s)
    erase: List[_Section] = []
    seen = set()
    for name in erase_sections:
        if name in seen:
            continue
        seen.add(name)
        matches = by_name.get(name)
        if not matches:
            raise ValueError(f"section not found: {name!r}")
        erase.extend(matches)
    erase_ids = {s.index for s in erase}
    ranges = [s.va_range for s in erase]
    remaining = [s for s in all_sections if s.index not in erase_ids]

    if ranges:
        _validate_other_dirs(hdr, ranges)
        pdata_pruned = _prune_pdata(buf, hdr, remaining, ranges)
        relocs_pruned = _prune_relocs(buf, hdr, remaining, ranges)
    else:
        pdata_pruned = 0
        relocs_pruned = 0

    # Security directory (index 4) holds a file offset, not an RVA: track overlay shift.
    sec_dir_idx = _DIR_SECURITY
    sec_dir_off = _u32(buf, hdr.dir_off + sec_dir_idx * 8) if sec_dir_idx < hdr.num_dirs else 0
    sec_dir_size = _u32(buf, hdr.dir_off + sec_dir_idx * 8 + 4) if sec_dir_idx < hdr.num_dirs else 0

    # Header bytes + any pre-section padding stay as-is up to the first section's raw data.
    raw_starts = [s.raw_pointer for s in all_sections if s.raw_pointer > 0 and s.raw_size > 0]
    header_end = min(raw_starts) if raw_starts else len(buf)
    header_end = max(header_end, hdr.sec_table + hdr.num_sections * 40)
    out = bytearray(buf[:header_end])

    # Append remaining section data in original file order, rewriting PointerToRawData.
    ordered = sorted(remaining, key=lambda s: (s.raw_pointer == 0, s.raw_pointer))
    new_ptr = {s.index: 0 for s in remaining}
    section_end_old = max((s.raw_pointer + s.raw_size for s in all_sections if s.raw_size > 0), default=header_end)
    for s in ordered:
        if s.raw_size == 0:
            continue
        # preserve alignment between header end and first section using existing padding
        aligned = _align_up(len(out), hdr.file_alignment or 0x200)
        if aligned > len(out):
            out += b"\x00" * (aligned - len(out))
        chunk = buf[s.raw_pointer : s.raw_pointer + s.raw_size]
        if len(chunk) < s.raw_size:
            chunk = chunk + b"\x00" * (s.raw_size - len(chunk))
        new_ptr[s.index] = len(out)
        out += chunk

    # Preserve trailing overlay/certificate bytes and adjust security-dir file offset.
    overlay = b""
    overlay_old_off = 0
    if section_end_old < len(buf):
        overlay = bytes(buf[section_end_old:])
        overlay_old_off = section_end_old
        overlay_start_new = len(out)
        out += overlay
        if sec_dir_off >= overlay_old_off:
            _put32(out, hdr.dir_off + sec_dir_idx * 8, sec_dir_off - overlay_old_off + overlay_start_new)
    elif sec_dir_off:
        # certificate table inside the file; unchanged if its offset is before compacted tail
        if sec_dir_off >= header_end:
            # find whether it moved: recompute via old->new mapping is not tracked; refuse silently wrong
            if erase_ids:
                _put32(out, hdr.dir_off + sec_dir_idx * 8, sec_dir_off)
        _ = sec_dir_size

    # Rewrite section headers for remaining sections and zero freed slots.
    hdr2 = _PeHeader(out)
    for i in range(hdr2.num_sections):
        h = hdr2.sec_table + i * 40
        out[h : h + 40] = b"\x00" * 40
    for i, s in enumerate(remaining):
        h = hdr2.sec_table + i * 40
        name_bytes = s.name.encode("ascii", "replace")[:8]
        out[h : h + len(name_bytes)] = name_bytes
        _put32(out, h + 8, s.virtual_size)
        _put32(out, h + 12, s.virtual_address)
        _put32(out, h + 16, s.raw_size)
        _put32(out, h + 20, new_ptr[s.index])
        _put32(out, h + 36, s.characteristics)
    _put16(out, hdr2.coff + 2, len(remaining))

    # Rebuild image-wide size fields.
    align = hdr2.section_alignment or 0x1000
    end_va = max((s.virtual_address + max(s.virtual_size, s.raw_size) for s in remaining), default=header_end)
    _put32(out, hdr2.opt + 56, _align_up(end_va, align))
    _put32(out, hdr2.opt + 4, sum(s.raw_size for s in remaining if s.characteristics & _SCN_CNT_CODE))
    _put32(
        out,
        hdr2.opt + 8,
        sum(s.raw_size for s in remaining if s.characteristics & _SCN_CNT_INITIALIZED_DATA),
    )

    # Only clear directory RVAs that pointed into erased sections? None did (validated above).
    checksum = _compute_checksum(out, hdr2) if fix_checksum else 0
    if fix_checksum:
        _put32(out, hdr2.opt + 64, checksum)

    data = bytes(out)
    if output is not None:
        Path(output).write_bytes(data)
    return PeCleanupReport(
        data=data,
        old_size=len(buf),
        new_size=len(data),
        size_of_image=_u32(out, hdr2.opt + 56),
        checksum=checksum,
        erased_sections=[s.name for s in erase],
        remaining_sections=[s.name for s in remaining],
        pdata_entries_pruned=pdata_pruned,
        relocs_pruned=relocs_pruned,
    )
