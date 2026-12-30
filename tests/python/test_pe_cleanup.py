"""PE cleanup: erase dead sections, compact raw data, prune pdata/relocs, fix headers/checksum."""

from __future__ import annotations

import struct
from pathlib import Path

import karyo

FUNC_VA = 0x140001000


def _build_pe(sections: list[tuple[str, int, int, bytes]], dirs: dict[int, tuple[int, int]] | None = None) -> bytes:
    """Sections: (name, rva, characteristics, raw_data) in header order; raw data 0x200-aligned."""
    n = len(sections)
    headers_end = 0x400
    raw_offsets = []
    cursor = headers_end
    for _, _, _, data in sections:
        raw_offsets.append(cursor)
        cursor += max(0x200, (len(data) + 0x1FF) // 0x200 * 0x200)
    pe = bytearray(cursor)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    nt = 0x80
    pe[nt : nt + 4] = b"PE\x00\x00"
    coff = nt + 4
    struct.pack_into("<H", pe, coff + 0, 0x8664)
    struct.pack_into("<H", pe, coff + 2, n)
    struct.pack_into("<H", pe, coff + 16, 0xF0)
    struct.pack_into("<H", pe, coff + 18, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", pe, opt + 0, 0x020B)
    struct.pack_into("<I", pe, opt + 16, 0x1000)
    struct.pack_into("<Q", pe, opt + 24, 0x140000000)
    struct.pack_into("<I", pe, opt + 32, 0x1000)
    struct.pack_into("<I", pe, opt + 36, 0x200)
    struct.pack_into("<H", pe, opt + 48, 6)
    pe[opt + 56 : opt + 60] = (0).to_bytes(4, "little")
    struct.pack_into("<I", pe, opt + 60, 0x400)
    struct.pack_into("<H", pe, opt + 68, 3)
    struct.pack_into("<I", pe, opt + 108, 16)
    for idx, (rva, size) in (dirs or {}).items():
        struct.pack_into("<II", pe, opt + 112 + idx * 8, rva, size)
    sec_table = opt + 0xF0
    max_end = 0
    for i, (name, rva, chars, data) in enumerate(sections):
        h = sec_table + i * 40
        nb = name.encode("ascii")[:8]
        pe[h : h + len(nb)] = nb
        raw_size = max(0x200, (len(data) + 0x1FF) // 0x200 * 0x200)
        vsize = max(len(data), 0x200)
        struct.pack_into("<I", pe, h + 8, vsize)
        struct.pack_into("<I", pe, h + 12, rva)
        struct.pack_into("<I", pe, h + 16, raw_size)
        struct.pack_into("<I", pe, h + 20, raw_offsets[i])
        struct.pack_into("<I", pe, h + 36, chars)
        pe[raw_offsets[i] : raw_offsets[i] + len(data)] = data
        max_end = max(max_end, rva + vsize)
    struct.pack_into("<I", pe, opt + 56, (max_end + 0xFFF) // 0x1000 * 0x1000)
    return bytes(pe)


def _base_text() -> bytes:
    # mov eax,42; ret  (at offset 0)
    return bytes.fromhex("B82A000000C3")


def _project(tmp_path: Path, pe: bytes, name: str = "clean.exe") -> karyo.Project:
    exe = tmp_path / name
    exe.write_bytes(pe)
    return karyo.create(exe, tmp_path / f"{name}.ws", discover_functions=False)


def test_erase_trailing_section_compacts_file_and_fixes_headers(tmp_path: Path) -> None:
    pe = _build_pe(
        [
            (".text", 0x1000, 0x60000020, _base_text()),
            (".data", 0x2000, 0xC0000040, b"\x07" * 0x200),
            (".vmp", 0x3000, 0xE0000060, b"\x90" * 0x800),
        ]
    )
    rep = karyo.clean_pe(pe, erase_sections=[".vmp"])
    assert rep.erased_sections == [".vmp"]
    assert rep.remaining_sections == [".text", ".data"]
    assert rep.new_size == len(pe) - 0x800
    assert rep.size_of_image == 0x3000
    out = rep.data
    nsec = struct.unpack_from("<H", out, 0x80 + 4 + 2)[0]
    assert nsec == 2
    opt = 0x80 + 4 + 20
    checksum = struct.unpack_from("<I", out, opt + 64)[0]
    assert checksum != 0 and checksum == rep.checksum
    assert checksum == karyo.pe_checksum(out)
    # The cleaned image still loads and runs at the original VAs.
    (tmp_path / "c.exe").write_bytes(out)
    proj = karyo.create(tmp_path / "c.exe", tmp_path / "c.ws", discover_functions=False)
    res = proj.emulate(FUNC_VA, max_insns=100)
    assert res.halted_cleanly and res.final_regs["rax"] == 42


def test_erase_middle_section_keeps_rvas_and_repacks_raw(tmp_path: Path) -> None:
    data = bytearray(0x200)
    data[0x10:0x14] = b"\xEF\xBE\xAD\xDE"
    pe = _build_pe(
        [
            (".text", 0x1000, 0x60000020, _base_text()),
            (".rdata", 0x2000, 0x40000040, b"\x11" * 0x400),
            (".data", 0x3000, 0xC0000040, bytes(data)),
        ]
    )
    rep = karyo.clean_pe(pe, erase_sections=[".rdata"])
    out = rep.data
    assert rep.remaining_sections == [".text", ".data"]
    assert rep.new_size == len(pe) - 0x400
    # .data moved earlier in the file but keeps its VA, so reads still resolve.
    hdr = 0x80 + 4 + 20 + 0xF0
    data_raw = struct.unpack_from("<I", out, hdr + 40 + 20)[0]
    assert data_raw == 0x600
    (tmp_path / "m.exe").write_bytes(out)
    proj = karyo.create(tmp_path / "m.exe", tmp_path / "m.ws", discover_functions=False)
    assert proj.read_bytes(0x140003010, 4) == b"\xEF\xBE\xAD\xDE"


def test_prunes_pdata_and_reloc_entries_into_erased_section(tmp_path: Path) -> None:
    # .rdata layout: pdata rows at 0x2000 (2 rows, second in .vmp VA), reloc block at 0x2040.
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1010, 0)
    struct.pack_into("<III", rdata, 12, 0x3000, 0x3010, 0)
    # one reloc block for RVA 0x1000 (kept) and one for 0x3000 (erased -> block dropped)
    struct.pack_into("<II", rdata, 0x40, 0x1000, 12)
    struct.pack_into("<HH", rdata, 0x48, 0xA000, 0x0000)
    struct.pack_into("<II", rdata, 0x4C, 0x3000, 12)
    struct.pack_into("<HH", rdata, 0x54, 0xA000, 0x0000)
    pe = _build_pe(
        [
            (".text", 0x1000, 0x60000020, _base_text()),
            (".rdata", 0x2000, 0x40000040, bytes(rdata)),
            (".vmp", 0x3000, 0xE0000060, b"\x90" * 0x200),
        ],
        dirs={3: (0x2000, 24), 5: (0x2040, 24)},
    )
    rep = karyo.clean_pe(pe, erase_sections=[".vmp"])
    assert rep.pdata_entries_pruned == 1
    assert rep.relocs_pruned == 1
    out = rep.data
    opt = 0x80 + 4 + 20
    pdata_rva, pdata_size = struct.unpack_from("<II", out, opt + 112 + 3 * 8)
    assert (pdata_rva, pdata_size) == (0x2000, 12)
    reloc_rva, reloc_size = struct.unpack_from("<II", out, opt + 112 + 5 * 8)
    assert reloc_rva == 0x2040 and reloc_size == 12
    # .rdata raw starts at 0x400 now (second section), find block
    (tmp_path / "p.exe").write_bytes(out)
    proj = karyo.create(tmp_path / "p.exe", tmp_path / "p.ws", discover_functions=False)
    assert [e.start_va - 0x140000000 for e in proj.pdata_entries] == [0x1000]


def test_fails_closed_when_other_directory_points_into_erased_section() -> None:
    pe = _build_pe(
        [
            (".text", 0x1000, 0x60000020, _base_text()),
            (".vmp", 0x3000, 0xE0000060, b"\x90" * 0x200),
        ],
        dirs={0: (0x3000, 0x40)},  # export directory inside .vmp
    )
    try:
        karyo.clean_pe(pe, erase_sections=[".vmp"])
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "export" in str(exc)


def test_cleaned_patched_binary_still_emulates_detour(tmp_path: Path) -> None:
    pe = _build_pe(
        [
            (".text", 0x1000, 0x60000020, _base_text()),
            (".vmp", 0x3000, 0xE0000060, b"\x90" * 0x200),
        ]
    )
    orig = tmp_path / "orig.exe"
    orig.write_bytes(pe)
    orig.write_bytes(pe)
    proj = karyo.create(orig, tmp_path / "orig.ws")
    patched = tmp_path / "patched.exe"
    rep = proj.patch_binary(patched, functions=[FUNC_VA])
    assert rep.functions and len(rep.functions) == 1
    cleaned = tmp_path / "cleaned.exe"
    crep = karyo.clean_pe(patched, cleaned, erase_sections=[".vmp"])
    assert ".vmp" in crep.erased_sections
    cproj = karyo.create(cleaned, tmp_path / "cleaned.ws", discover_functions=False)
    res = cproj.emulate(FUNC_VA, max_insns=2000)
    assert res.halted_cleanly and res.final_regs["rax"] == 42
