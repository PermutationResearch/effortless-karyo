"""Expanded x64 unwind checks for Karyo emitted prologues.

These tests decode the on-disk Win64 UNWIND_INFO rather than checking only that
its version/prolog fields are nonzero. They verify every saved nonvolatile
register, exact prologue instruction offsets, stack allocation sizes, and
fail-closed detection of swapped/duplicated register metadata. Two integration
tests apply the same checker to Karyo's generated function and raw-state shim.
"""
from __future__ import annotations

import struct
from pathlib import Path

import karyo
import pytest

from test_extracted_vm_regressions import _build_pe64_with_reloc_and_pdata
from test_phase4_vm_devirt_e2e import build_pe64_three_sections

NONVOL_REGS = {
    "rbx": 3,
    "rbp": 5,
    "rsi": 6,
    "rdi": 7,
    "r12": 12,
    "r13": 13,
    "r14": 14,
    "r15": 15,
}
REG_BY_NUM = {v: k for k, v in NONVOL_REGS.items()}


def decode_unwind_info(info: bytes) -> tuple[int, list[tuple[int, int, int, int]]]:
    """Return (prolog_size, code tuples) for version-1 Win64 UNWIND_INFO."""
    assert len(info) >= 4
    vf, prolog, count, frame = info[0], info[1], info[2], info[3]
    assert (vf & 7) == 1, f"unexpected unwind version {vf & 7}"
    raw = info[4:4 + count * 2]
    assert len(raw) == count * 2
    codes: list[tuple[int, int, int, int]] = []
    i = 0
    while i < count:
        co, oo = raw[2 * i], raw[2 * i + 1]
        op, opinfo = oo & 0xF, oo >> 4
        if op == 0:  # PUSH_NONVOL
            codes.append((co, 0, opinfo, 0))
            i += 1
        elif op == 1:  # ALLOC_LARGE
            if opinfo == 0:
                size = struct.unpack_from("<H", raw, 2 * i + 2)[0] * 8
                i += 2
            elif opinfo == 1:
                size = struct.unpack_from("<I", raw, 2 * i + 2)[0]
                i += 3
            else:
                raise AssertionError(f"ALLOC_LARGE opinfo {opinfo}")
            codes.append((co, 1, opinfo, size))
        elif op == 2:  # ALLOC_SMALL
            codes.append((co, 2, opinfo, opinfo * 8 + 8))
            i += 1
        elif op == 3:  # SET_FPREG
            codes.append((co, 3, opinfo, 0))
            i += 1
        elif op == 4:  # SAVE_NONVOL
            slot = struct.unpack_from("<H", raw, 2 * i + 2)[0]
            codes.append((co, 4, opinfo, slot * 8))
            i += 2
        elif op == 5:  # SAVE_NONVOL_FAR
            slot = struct.unpack_from("<I", raw, 2 * i + 2)[0]
            codes.append((co, 5, opinfo, slot))
            i += 3
        elif op == 8:  # SAVE_XMM128
            slot = struct.unpack_from("<H", raw, 2 * i + 2)[0]
            codes.append((co, 8, opinfo, slot * 16))
            i += 2
        elif op == 9:  # SAVE_XMM128_FAR
            slot = struct.unpack_from("<I", raw, 2 * i + 2)[0]
            codes.append((co, 9, opinfo, slot))
            i += 3
        else:
            raise AssertionError(f"unsupported UWOP {op}")
    assert codes and (codes[0][0] >= codes[-1][0])
    return prolog, codes


def _alloc_op(code_off: int, size: int) -> tuple[int, int, int, int]:
    assert size > 0 and size % 8 == 0
    if 8 <= size <= 128 and (size - 8) % 8 == 0:
        return (code_off, 2, (size - 8) // 8, size)
    if size // 8 <= 0xFFFF:
        return (code_off, 1, 0, size)
    return (code_off, 1, 1, size)


def expected_from_prologue(proj, start_va: int, prolog_size: int):
    """Derive the unwind ops that the actual prologue instructions require."""
    ops = []
    insns = proj.disasm(start_va, max_insns=96)
    for ins in insns:
        rel_end = ins["va"] - start_va + ins["length"]
        if rel_end > prolog_size:
            break
        mnem = ins["mnemonic"]
        operands = ins["operands"]
        if mnem == "push" and operands and operands[0]["type"] == "reg":
            reg = operands[0]["reg"]
            if reg in NONVOL_REGS:
                ops.append((rel_end, 0, NONVOL_REGS[reg], 0))
        elif mnem == "sub" and len(operands) == 2 and operands[0].get("reg") == "rsp" \
                and operands[1]["type"] == "imm":
            ops.append(_alloc_op(rel_end, operands[1]["imm"]))
        elif mnem in ("mov", "movaps", "movups", "movdqa") and len(operands) == 2:
            dst, src = operands
            if dst["type"] == "mem" and dst.get("base_reg") == "rsp" and not dst.get("index_reg"):
                disp = dst["disp"]
                if src["type"] == "reg" and src["reg"] in NONVOL_REGS:
                    assert disp % 8 == 0
                    slot = disp // 8
                    op = 4 if slot <= 0xFFFF else 5
                    ops.append((rel_end, op, NONVOL_REGS[src["reg"]], disp))
                elif src["type"] == "reg" and src["reg"].startswith("xmm"):
                    assert disp % 16 == 0
                    xn = int(src["reg"][3:])
                    op = 8 if disp // 16 <= 0xFFFF else 9
                    ops.append((rel_end, op, xn, disp))
    return ops


def unwind_matches_prologue(proj, start_va: int, info: bytes) -> bool:
    prolog_size, codes = decode_unwind_info(info)
    expected = sorted(expected_from_prologue(proj, start_va, prolog_size),
                      key=lambda c: -c[0])
    return codes == expected


def test_expanded_metadata_detects_six_register_mutations(tmp_path: Path) -> None:
    """Six nonvolatile saves (including high regs), NOP padding and an allocation."""
    code = (
        b"\x53"                  # push rbx
        b"\x41\x54"              # push r12
        b"\x90"                  # nop
        b"\x41\x55"              # push r13
        b"\x41\x56"              # push r14
        b"\x90\x90"              # nop; nop
        b"\x56"                  # push rsi
        b"\x57"                  # push rdi
        b"\x48\x83\xEC\x28"      # sub rsp, 0x28
        b"\xC3"                  # ret
    )
    proj = karyo.from_raw_code("x86_64", 0x140000000, 0x140001000, code, tmp_path / "raw.karyo")
    # Manually encoded version-1 UNWIND_INFO (independent of helper encoders):
    # prolog=16; count=7 slots; descending code offsets: alloc_small(40), pushes.
    header = bytes([0x01, 0x10, 0x07, 0x00])
    slots = bytes([
        0x10, 0x42,              # sub rsp,0x28 -> UWOP_ALLOC_SMALL info=4 -> 40
        0x0C, 0x70,              # push rdi -> UWOP_PUSH_NONVOL reg=7
        0x0B, 0x60,              # push rsi -> reg=6
        0x08, 0xE0,              # push r14 -> reg=14
        0x06, 0xD0,              # push r13 -> reg=13
        0x03, 0xC0,              # push r12 -> reg=12
        0x01, 0x30,              # push rbx -> reg=3
    ])
    info = header + slots + b"\x00\x00"  # even-slot padding
    assert unwind_matches_prologue(proj, 0x140001000, info)

    # Adjacent swap: r12 and r13 exchange register numbers.
    swapped = bytearray(info)
    swapped[4 + 2 * 4 + 1], swapped[4 + 2 * 5 + 1] = swapped[4 + 2 * 5 + 1], swapped[4 + 2 * 4 + 1]
    assert not unwind_matches_prologue(proj, 0x140001000, bytes(swapped))

    # Distant swap: rbx and r14 exchange numbers.
    distant = bytearray(info)
    distant[4 + 2 * 2 + 1], distant[4 + 2 * 6 + 1] = distant[4 + 2 * 6 + 1], distant[4 + 2 * 2 + 1]
    assert not unwind_matches_prologue(proj, 0x140001000, bytes(distant))

    # Duplicate/omit: r14's slot names rbx instead.
    dup = bytearray(info)
    dup[4 + 2 * 2 + 1] = 0x30
    assert not unwind_matches_prologue(proj, 0x140001000, bytes(dup))

    # Rotation: last four push fields shift by one.
    rot = bytearray(info)
    regs = [rot[4 + 2 * i + 1] for i in range(3, 7)]
    for i in range(3, 7):
        rot[4 + 2 * i + 1] = regs[(i - 3 + 1) % 4]
    assert not unwind_matches_prologue(proj, 0x140001000, bytes(rot))


def test_raw_state_shim_unwind_matches_all_saved_registers(tmp_path: Path) -> None:
    """The x64 raw-state shim must describe every nonvolatile GPR save and its stack alloc."""
    code = bytes.fromhex("488d4105c3")  # lea rax,[rcx+5]; ret
    text = bytearray(b"\xCC" * 0x400)
    text[:len(code)] = code
    exe = tmp_path / "raw.exe"
    image = bytearray(_build_pe64_with_reloc_and_pdata(
        bytes(text), b"\x00" * 0x200, pdata_entries=[(0x1000, 0x1010, 0x2000)], pdata_rva=0x1800
    ))
    va = 0x140001000
    # The original fixture had a zero-filled UNWIND_INFO at RVA 0x2000.
    bad = tmp_path / "zero_version.exe"
    bad.write_bytes(image)
    invalid = karyo.create(bad, tmp_path / "invalid_ws")
    head = invalid.head
    with invalid.experiment("unknown_version") as exp:
        invalid.func(va).lift(raw_state_abi=True)
        assert exp.prove_staged(va).status == "smt_proven"
        with pytest.raises(RuntimeError, match="unwind validation failed: unsupported version"):
            exp.commit("invalid")
        assert invalid.head == head
    assert karyo.open(tmp_path / "invalid_ws").head == head

    # Version 1, no prologue or saved registers for the input leaf.
    image[0x1000:0x1004] = bytes([1, 0, 0, 0])
    exe.write_bytes(image)
    proj = karyo.create(exe, tmp_path / "raw_ws")
    with proj.experiment("raw") as exp:
        proj.func(va).lift(raw_state_abi=True)
        proof = exp.prove_staged(va)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        exp.commit("raw")
    out = tmp_path / "raw_patched.exe"
    rep = proj.patch_binary(out, [va], use_raw_state_shim=True)
    assert rep.functions[0].injected_code_va != 0

    patched = karyo.create(out, tmp_path / "raw_out", discover_functions=False)
    shim = min(patched.pdata_entries, key=lambda e: e.start_va)
    info = patched.overlay.read(shim.unwind_va, 64)
    prolog, codes = decode_unwind_info(info)
    expected = sorted(expected_from_prologue(patched, shim.start_va, prolog),
                      key=lambda c: -c[0])
    assert codes == expected
    saved = {REG_BY_NUM[c[2]] for c in codes if c[1] == 4 and c[2] in REG_BY_NUM}
    assert saved == set(NONVOL_REGS), saved
    allocs = [c for c in codes if c[1] in (1, 2)]
    assert allocs == [(7, 1, 0, 0xA8)], allocs
    assert prolog == 0x5E


def test_generated_function_unwind_matches_emitted_prologue(tmp_path: Path) -> None:
    """Case-24 style lifted function: generated .pdata/.xdata must match its real prologue."""
    code = bytes.fromhex(
        "4889c84989ca89d149d3e289c14831d0"
        "48d3e24d89c34489c949d3e34931d24c"
        "31c04c31c84489c149d3e14d31d94d31"
        "d14c31c8c3"
    )
    base = 0x140000000
    va = base + 0x1080
    text = bytearray(b"\xCC" * 0x400)
    text[0] = 0xC3
    text[0x80:0x80 + len(code)] = code
    rdata = struct.pack("<III4xI", 0x1000, 0x1400, 0x2010, 1)
    image = bytearray(build_pe64_three_sections(bytes(text), rdata))
    nt = struct.unpack_from("<I", image, 0x3C)[0]
    struct.pack_into("<II", image, nt + 24 + 112 + 3 * 8, 0x2000, 12)
    exe = tmp_path / "gen_in.exe"
    exe.write_bytes(image)
    proj = karyo.create(exe, tmp_path / "gen_ws")
    with proj.experiment("gen") as exp:
        ir = proj.func(va).lift(opt_pipeline=karyo.passes.CLEAN_LIFT_PIPELINE)
        assert ir.verify()[0]
        proof = exp.prove_staged(va)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        exp.commit("gen")
    out = tmp_path / "gen_out.exe"
    rep = proj.patch_binary(out, [va], wipe_ranges=[(base + 0x1100, base + 0x1380)])
    patched = karyo.create(out, tmp_path / "gen_out_ws", discover_functions=False)
    generated = [e for e in patched.pdata_entries if e.start_va >= base + 0x1100]
    assert generated, patched.pdata_entries
    target = max(generated, key=lambda e: e.start_va)
    info = patched.overlay.read(target.unwind_va, 64)
    prolog, codes = decode_unwind_info(info)
    expected = sorted(expected_from_prologue(patched, target.start_va, prolog),
                      key=lambda c: -c[0])
    assert codes == expected, (codes, expected)
    assert any(c[1] == 0 for c in codes), codes  # at least one pushed nonvolatile register


def test_chained_unwind_rejects_and_x86_32_promotes(tmp_path: Path) -> None:
    """Win64 chained metadata rejects; PE32 has no RUNTIME_FUNCTION table and promotes end-to-end."""
    code = bytes.fromhex("488d4105c3")  # lea rax, [rcx+5]; ret
    text = bytearray(b"\xCC" * 0x400)
    text[:len(code)] = code
    image = bytearray(_build_pe64_with_reloc_and_pdata(
        bytes(text), b"\x00" * 0x200, pdata_entries=[(0x1000, 0x1010, 0x2010)], pdata_rva=0x1800
    ))
    image[0x1010:0x1014] = bytes([0x21, 0, 0, 0])  # version 1, UNW_FLAG_CHAININFO (4 << 3)
    exe = tmp_path / "chained.exe"
    exe.write_bytes(image)
    va = 0x140001000
    proj = karyo.create(exe, tmp_path / "chained_ws")
    head = proj.head
    with proj.experiment("chained") as exp:
        proj.func(va).lift()
        proof = exp.prove_staged(va)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        with pytest.raises(RuntimeError, match="unwind validation failed: unsupported"):
            exp.commit("chained")
    assert proj.head == head
    assert karyo.open(tmp_path / "chained_ws").head == head

    from test_patcher_and_abi_hardening import _build_pe32_with_reloc
    pe32 = tmp_path / "leaf32.exe"
    pe32.write_bytes(_build_pe32_with_reloc(b"\xB8\x2A\x00\x00\x00\xC3", b"\x00" * 0x40))
    proj32 = karyo.create(pe32, tmp_path / "ws32")
    head32 = proj32.head
    with proj32.experiment("x86") as exp:
        proj32.func(0x401000).lift()
        proof = exp.prove_staged(0x401000)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        committed = exp.commit("x86")
    assert proj32.head == committed and committed != head32
    out32 = tmp_path / "leaf32_patched.exe"
    rep = proj32.patch_binary(out32, [0x401000])
    assert len(rep.functions) == 1 and out32.exists()
    patched32 = karyo.create(out32, tmp_path / "ws32_patched", discover_functions=False)
    emu = patched32.emulate(0x401000)
    assert emu.halted_cleanly, emu.error
    assert emu.final_regs["eax"] == 42


def test_jmp_thunk_stale_unwind_metadata_commits(tmp_path: Path) -> None:
    """A `jmp` thunk overwrites its original prologue but its `.pdata` row may remain;
    commit must accept the structurally valid record instead of rejecting the patch."""
    code = bytearray(b"\xCC" * 0x400)
    code[:6] = b"\xE9\x00\x00\x00\x00\xC3"  # jmp +0; ret
    image = bytearray(_build_pe64_with_reloc_and_pdata(
        bytes(code), b"\x00" * 0x200, pdata_entries=[(0x1000, 0x1010, 0x2010)], pdata_rva=0x1800
    ))
    image[0x1010:0x1014] = bytes([1, 0, 0, 0])
    exe = tmp_path / "jmp_thunk.exe"
    exe.write_bytes(image)
    va = 0x140001000
    proj = karyo.create(exe, tmp_path / "jmp_thunk_ws")
    with proj.experiment("jmp_thunk") as exp:
        proj.func(va).lift(raw_state_abi=True)
        proof = exp.prove_staged(va)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        exp.commit("jmp_thunk")
