"""Trace-driven block recovery and Win64 exception/SEH metadata matrix."""

from __future__ import annotations

import struct
from pathlib import Path

import karyo
from test_phase4_vm_devirt_e2e import build_pe64_three_sections


def _pe_with_exception_table(text: bytes, rdata: bytes, pdata_rva: int = 0x2000) -> bytes:
    pe = bytearray(build_pe64_three_sections(text, rdata, b"\x00" * 0x400))
    # DataDirectory[3] (EXCEPTION_TABLE) is at optional-header offset 112 + 3*8 = 136.
    opt = 0x80 + 4 + 20
    struct.pack_into("<II", pe, opt + 136, pdata_rva, 12)
    return bytes(pe)


def test_trace_cfg_only_contains_executed_path(tmp_path: Path) -> None:
    # test rcx, rcx; je taken; mov eax, ecx; ret; nop; nop; taken: mov eax, 7; ret
    code = (
        b"\x48\x85\xC9"
        b"\x74\x05"
        b"\x89\xC8"
        b"\xC3"
        b"\x90\x90"
        b"\xB8\x07\x00\x00\x00"
        b"\xC3"
    )
    exe = tmp_path / "trace.exe"
    exe.write_bytes(build_pe64_three_sections(code, b""))
    proj = karyo.create(exe, tmp_path / "ws")
    va = 0x140001000

    nonzero = proj.emulate(va, regs={"rcx": 5})
    assert nonzero.halted_cleanly
    cfg_a = proj.build_trace_cfg(nonzero)
    assert set(cfg_a.blocks) == {va, va + 5}
    assert cfg_a.blocks[va].successors == [va + 5]
    assert va + 0xB not in cfg_a.blocks

    zero = proj.emulate(va, regs={"rcx": 0})
    assert zero.halted_cleanly
    cfg_b = proj.build_trace_cfg(zero)
    assert set(cfg_b.blocks) == {va, va + 0xA}
    assert cfg_b.blocks[va].successors == [va + 0xA]
    assert va + 5 not in cfg_b.blocks

    lifted = proj.lift_trace_cfg(va, nonzero)
    ok, err = lifted.verify()
    assert ok, err
    assert "bb_140001005" in lifted.text
    assert "bb_14000100a" not in lifted.text
    assert "karyo.intrinsic.unexplored" in lifted.text


def test_c_scope_table_matrix(tmp_path: Path) -> None:
    text = bytearray(b"\x90" * 0x40)
    rdata = bytearray(0x400)
    # One .pdata row: [0x1000, 0x1040) -> UNWIND_INFO at 0x2100.
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1040, 0x2100)
    # UNWIND_INFO: version 1, EHANDLER; no codes; handler RVA; scope table follows.
    rdata[0x100:0x104] = bytes([0x09, 0, 0, 0])
    struct.pack_into("<II", rdata, 0x104, 0x1080, 0)  # handler + placeholder
    # Scope table at RVA 0x2108 (file offset 0x108): nested finally and except.
    struct.pack_into("<I", rdata, 0x108, 2)
    struct.pack_into("<IIII", rdata, 0x10C, 0x1004, 0x1010, 0x1050, 0)
    struct.pack_into("<IIII", rdata, 0x11C, 0x1008, 0x1020, 0x1060, 0x1088)
    exe = tmp_path / "scope.exe"
    exe.write_bytes(_pe_with_exception_table(bytes(text), bytes(rdata)))
    proj = karyo.create(exe, tmp_path / "ws")
    info = proj.seh_info(0x140001000)
    assert info is not None and info.kind == "c_specific"
    assert info.unwind is not None and info.unwind.has_handler
    assert info.unwind.handler_va == 0x140001080
    assert info.c_scopes is not None and info.c_scopes.catches()
    assert info.c_scopes.finally_blocks() == [0x140001050]

    assert info.steps_at(0x140001003) == []
    only_finally = info.steps_at(0x140001004)
    assert [s.kind for s in only_finally] == ["finally"]
    assert only_finally[0].code_va == 0x140001050

    both = info.steps_at(0x14000100C)
    assert [s.kind for s in both] == ["finally", "except"]
    assert both[1].handler_va == 0x140001088
    assert both[1].code_va == 0x140001088
    assert both[1].filter_va == 0x140001060
    assert not both[1].catches_all

    only_except = info.steps_at(0x140001018)
    assert [s.kind for s in only_except] == ["except"]
    assert info.steps_at(0x140001020) == []


def test_c_scope_table_rejects_bad_ranges(tmp_path: Path) -> None:
    text = bytearray(b"\x90" * 0x40)
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1040, 0x2100)
    rdata[0x100:0x104] = bytes([0x09, 0, 0, 0])
    struct.pack_into("<II", rdata, 0x104, 0x1080, 0)
    struct.pack_into("<I", rdata, 0x108, 1)
    # End address outside the function.
    struct.pack_into("<IIII", rdata, 0x10C, 0x1004, 0x1050, 0x1050, 0)
    exe = tmp_path / "bad_scope.exe"
    exe.write_bytes(_pe_with_exception_table(bytes(text), bytes(rdata)))
    proj = karyo.create(exe, tmp_path / "ws")
    info = proj.seh_info(0x140001000)
    assert info is not None and info.c_scopes is None


def test_cxx_funcinfo_v3_matrix(tmp_path: Path) -> None:
    text = bytearray(b"\x90" * 0x40)
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1040, 0x2100)
    rdata[0x100:0x104] = bytes([0x09, 0, 0, 0])
    struct.pack_into("<II", rdata, 0x104, 0x1090, 0)  # handler + data at 0x2108
    struct.pack_into("<I", rdata, 0x108, 0x2200)     # FuncInfo RVA
    # FuncInfo v3 at 0x2200.
    struct.pack_into(
        "<IiIiIiIiII",
        rdata,
        0x200,
        0x19930522,  # magic
        3,           # states
        0x2240,      # state table
        1,           # tries
        0x2280,      # try table
        3,           # places
        0x2260,      # place table
        0,           # state in frame
        0,           # specification
        1,           # flags: synchronous, not noexcept
    )
    # States: state 0 destroys at 0x1020 and ends; state 1 catches (try low 1) then goes to state 0.
    struct.pack_into("<iI", rdata, 0x240, -1, 0x1020)
    struct.pack_into("<iI", rdata, 0x248, 0, 0)
    struct.pack_into("<iI", rdata, 0x250, -1, 0)
    # Places: [0x1000..0x1010) state 1, [0x1010..) state 0.
    struct.pack_into("<iI", rdata, 0x260, 0x1000, 1)
    struct.pack_into("<iI", rdata, 0x268, 0x1010, 0)
    struct.pack_into("<iI", rdata, 0x270, 0x1020, 2)
    # Try block: states 1..1, catches through state 2, one catch entry at 0x22A0.
    struct.pack_into("<iiiII", rdata, 0x280, 1, 1, 2, 1, 0x22A0)
    struct.pack_into("<IIIII", rdata, 0x2A0, 0, 0x22C0, 0, 0x1030, 0)
    exe = tmp_path / "cxx.exe"
    exe.write_bytes(_pe_with_exception_table(bytes(text), bytes(rdata)))
    proj = karyo.create(exe, tmp_path / "ws")
    info = proj.seh_info(0x140001000)
    assert info is not None and info.kind == "cxx"
    assert info.cxx is not None and info.cxx.version == 3
    assert not info.cxx.noexcept_
    assert info.cxx.handlers() == [0x140001030]

    steps = info.steps_at(0x140001000)
    assert [s.kind for s in steps] == ["catch", "destructor"]
    assert steps[0].code_va == 0x140001030
    assert steps[1].code_va == 0x140001020
    assert [s.kind for s in info.steps_at(0x140001018)] == ["destructor"]
    assert info.steps_at(0x140001030) == []


def test_cxx_funcinfo_v4_noexcept(tmp_path: Path) -> None:
    text = bytearray(b"\x90" * 0x40)
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1040, 0x2100)
    rdata[0x100:0x104] = bytes([0x09, 0, 0, 0])
    struct.pack_into("<II", rdata, 0x104, 0x1090, 0)
    struct.pack_into("<I", rdata, 0x108, 0x2200)
    # Version 4 header: noexcept only, no states/tries/places.
    rdata[0x200] = 0x40
    struct.pack_into("<I", rdata, 0x201, 0)
    exe = tmp_path / "cxx4.exe"
    exe.write_bytes(_pe_with_exception_table(bytes(text), bytes(rdata)))
    proj = karyo.create(exe, tmp_path / "ws")
    info = proj.seh_info(0x140001000)
    assert info is not None and info.kind == "cxx"
    assert info.cxx is not None and info.cxx.version == 4
    assert info.cxx.noexcept_ and info.is_noexcept
    assert info.steps_at(0x140001000) == []


def test_lsda_call_site_table_matrix() -> None:
    from karyo.seh import read_call_sites

    in_bits = bytes([0xFF, 0xFF, 0x01, 0x0A, 0x10, 0x05, 0, 0, 0x90, 0x01, 0x10, 0xC0, 0x01, 0])
    table = read_call_sites(in_bits, 0x100)
    assert table is not None and table.sound
    assert table.after(0x10) == "ends"
    assert table.after(0x11) == "passes"
    assert table.after(0x15) == "passes"
    assert table.after(0x16) == "ends"
    assert table.after(0x90) == "ends"
    assert table.after(0xA0) == "lands"
    assert table.after(0xA1) == "ends"

    bad = bytes([0xFF, 0xFF, 0x01, 0x05, 0xF0, 0x01, 0x11, 0, 0])
    assert read_call_sites(bad, 0x100) is not None
    assert not read_call_sites(bad, 0x100).sound
