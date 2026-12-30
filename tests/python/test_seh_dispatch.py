"""Win64 exception handling end-to-end: C scope-table dispatch and emission."""

from __future__ import annotations

import struct
from pathlib import Path

import karyo
from test_phase4_vm_devirt_e2e import build_pe64_three_sections

FUNC_VA = 0x140001000
TARGET_VA = 0x140001040
FINALLY_VA = 0x140001060
HANDLER_VA = 0x140001080
DATA_VA = 0x140003000

STATUS_ACCESS_VIOLATION = 0xC0000005
STATUS_BREAKPOINT = 0x80000003


def _pe_with_seh(text: bytes, rdata: bytes, rows: int = 1) -> bytes:
    pe = bytearray(build_pe64_three_sections(text, rdata, b"\x00" * 0x400))
    opt = 0x80 + 4 + 20
    struct.pack_into("<II", pe, opt + 136, 0x2000, rows * 12)
    return bytes(pe)


def _faulting_fn_and_handler_text() -> bytearray:
    """fn at 0x1000: sub rsp,0x28; mov eax,[rcx]; add rsp,0x28; ret.
    target at 0x1040: mov eax,42; add rsp,0x28; ret.
    finally at 0x1060: movabs rax, DATA_VA; mov dword [rax],7; ret.
    handler at 0x1080: ret.
    """
    text = bytearray(b"\xCC" * 0x400)
    text[0:12] = bytes.fromhex("4883EC288B014883C428C3")
    text[0x40 : 0x40 + 10] = bytes.fromhex("B82A0000004883C428C3")
    fin = b"\x48\xB8" + struct.pack("<Q", DATA_VA) + bytes.fromhex("C70007000000C3")
    text[0x60 : 0x60 + len(fin)] = fin
    text[0x80] = 0xC3
    return text


def _seh_rdata(scopes: list[tuple[int, int, int, int]]) -> bytearray:
    """One .pdata row [0x1000,0x1020) -> UNWIND_INFO at RVA 0x2100 with a C scope table."""
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1020, 0x2100)
    rdata[0x100:0x104] = bytes([0x09, 4, 1, 0])  # v1, UNW_FLAG_EHANDLER, prolog 4, count 1
    struct.pack_into("<H", rdata, 0x104, 0x4204)  # alloc_small at offset 4, size 0x28
    struct.pack_into("<H", rdata, 0x106, 0)
    struct.pack_into("<I", rdata, 0x108, 0x1080)  # language handler RVA
    struct.pack_into("<I", rdata, 0x10C, len(scopes))
    for i, (begin, end, handler, jump) in enumerate(scopes):
        struct.pack_into("<IIII", rdata, 0x110 + i * 16, begin, end, handler, jump)
    return rdata


def _project(tmp_path: Path, pe: bytes, name: str = "seh.exe") -> karyo.Project:
    exe = tmp_path / name
    exe.write_bytes(pe)
    return karyo.create(exe, tmp_path / f"{name}.ws")


def test_except_catch_all_enters_handler_and_restores_frame(tmp_path: Path) -> None:
    text = _faulting_fn_and_handler_text()
    rdata = _seh_rdata([(0x1000, 0x1008, 1, 0x1040)])
    proj = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata)))

    info = proj.seh_info(FUNC_VA)
    assert info is not None and info.kind == "c_specific"
    assert info.c_scopes is not None and info.c_scopes.catches()
    scope = info.c_scopes.scopes[0]
    assert scope.catches_all and scope.jump_target_va == TARGET_VA

    # Normal (non-faulting) execution is untouched by dispatch.
    clean = proj.emulate(FUNC_VA, regs={"rcx": DATA_VA}, max_insns=1000)
    assert clean.halted_cleanly and clean.exceptions == []

    res = proj.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000)
    assert res.halted_cleanly and res.error == ""
    assert res.final_regs["rax"] == 42
    assert len(res.exceptions) == 1
    exc = res.exceptions[0]
    assert exc["code"] == STATUS_ACCESS_VIOLATION
    assert exc["fault_pc"] == FUNC_VA + 4
    assert exc["action"] == "handled" and exc["handler_va"] == TARGET_VA
    assert exc["frame_index"] == 0

    off = proj.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000, dispatch_exceptions=False)
    assert not off.halted_cleanly and "Invalid memory read" in off.error
    assert off.exceptions == []


def test_except_filter_receives_exception_pointers(tmp_path: Path) -> None:
    text = _faulting_fn_and_handler_text()
    # Filter at 0x1060 (shares FINALLY_VA address): return ExceptionRecord->ExceptionCode == ACCESS_VIOLATION.
    filter_code = bytes.fromhex("488B018B003D050000C00F94C00FB6C0C3")
    text[0x60 : 0x60 + len(filter_code)] = filter_code
    rdata = _seh_rdata([(0x1000, 0x1008, 0x1060, 0x1040)])
    proj = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata)), "filter.exe")

    res = proj.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000)
    assert res.halted_cleanly and res.final_regs["rax"] == 42
    exc = res.exceptions[0]
    assert exc["filter_va"] == FINALLY_VA and exc["filter_result"] == 1
    assert exc["action"] == "handled"

    # A filter that returns EXCEPTION_CONTINUE_SEARCH (0) leaves the fault unhandled.
    reject_code = bytes.fromhex("488B018B003D785634120F94C00FB6C0C3")
    text2 = _faulting_fn_and_handler_text()
    text2[0x60 : 0x60 + len(reject_code)] = reject_code
    proj2 = _project(tmp_path, _pe_with_seh(bytes(text2), bytes(rdata)), "reject.exe")
    bad = proj2.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000)
    assert not bad.halted_cleanly and "Invalid memory read" in bad.error
    assert bad.exceptions[0]["action"] == "unhandled"
    assert bad.exceptions[0]["filter_result"] == 0


def test_breakpoint_int3_dispatch(tmp_path: Path) -> None:
    text = bytearray(b"\xCC" * 0x400)
    text[0:2] = b"\xCC\xC3"  # int3; ret
    text[0x40:0x46] = bytes.fromhex("B82A000000C3")  # mov eax,42; ret
    text[0x80] = 0xC3
    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1010, 0x2100)
    rdata[0x100:0x104] = bytes([0x09, 0, 0, 0])
    struct.pack_into("<I", rdata, 0x104, 0x1080)
    struct.pack_into("<I", rdata, 0x108, 1)
    struct.pack_into("<IIII", rdata, 0x10C, 0x1000, 0x1008, 1, 0x1040)
    proj = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata)), "int3.exe")

    res = proj.emulate(FUNC_VA, max_insns=1000)
    assert res.halted_cleanly and res.final_regs["rax"] == 42
    exc = res.exceptions[0]
    assert exc["code"] == STATUS_BREAKPOINT and exc["fault_pc"] == FUNC_VA
    assert exc["action"] == "handled"


def test_finally_runs_before_outer_except_and_when_unhandled(tmp_path: Path) -> None:
    text = _faulting_fn_and_handler_text()
    # Inner __finally scope nested inside the catching __except scope.
    rdata = _seh_rdata([(0x1000, 0x1008, 0x1060, 0), (0x1000, 0x1010, 1, 0x1040)])
    proj = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata)), "nested.exe")
    res = proj.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000, snapshot_ranges=[(DATA_VA, 4)])
    assert res.halted_cleanly and res.final_regs["rax"] == 42
    assert res.snapshots[DATA_VA] == b"\x07\x00\x00\x00"
    assert res.exceptions[0]["action"] == "handled"

    # Only a __finally scope: the fault stays unhandled but the finally body still runs.
    rdata_fin = _seh_rdata([(0x1000, 0x1008, 0x1060, 0)])
    proj2 = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata_fin)), "finally_only.exe")
    bad = proj2.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000, snapshot_ranges=[(DATA_VA, 4)])
    assert not bad.halted_cleanly and "Invalid memory read" in bad.error
    assert bad.snapshots[DATA_VA] == b"\x07\x00\x00\x00"
    assert bad.exceptions[0]["action"] == "unhandled"


def test_fault_in_callee_caught_by_caller_frame(tmp_path: Path) -> None:
    text = bytearray(b"\xCC" * 0x400)
    rel = 0x1080 - 0x1009
    text[0:12] = bytes.fromhex("4883EC28E8") + struct.pack("<i", rel) + bytes.fromhex("4883C428C3")
    text[0x40 : 0x40 + 10] = bytes.fromhex("B82A0000004883C428C3")
    text[0x80:0x83] = bytes.fromhex("8B01C3")  # mov eax,[rcx]; ret (leaf callee)

    rdata = bytearray(0x400)
    struct.pack_into("<III", rdata, 0, 0x1000, 0x1020, 0x2100)
    struct.pack_into("<III", rdata, 12, 0x1080, 0x1090, 0x2120)
    rdata[0x100:0x104] = bytes([0x09, 4, 1, 0])
    struct.pack_into("<H", rdata, 0x104, 0x4204)
    struct.pack_into("<H", rdata, 0x106, 0)
    struct.pack_into("<I", rdata, 0x108, 0x1080)
    struct.pack_into("<I", rdata, 0x10C, 1)
    struct.pack_into("<IIII", rdata, 0x110, 0x1000, 0x1010, 1, 0x1040)
    rdata[0x120:0x124] = bytes([0x01, 0, 0, 0])
    proj = _project(tmp_path, _pe_with_seh(bytes(text), bytes(rdata), rows=2), "outer.exe")

    res = proj.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000)
    assert res.halted_cleanly and res.final_regs["rax"] == 42
    exc = res.exceptions[0]
    assert exc["code"] == STATUS_ACCESS_VIOLATION
    assert exc["frame_index"] == 1 and exc["frame_pc"] == FUNC_VA + 9
    assert exc["action"] == "handled" and exc["handler_va"] == TARGET_VA


def test_patch_binary_emits_seh_scope_table_for_rebuilt_function(tmp_path: Path) -> None:
    text = bytearray(b"\xCC" * 0x400)
    text[0:3] = bytes.fromhex("8B01C3")  # rebuildable leaf: mov eax,[rcx]; ret
    text[0x40:0x46] = bytes.fromhex("B82A000000C3")
    fin = b"\x48\xB8" + struct.pack("<Q", DATA_VA) + bytes.fromhex("C70007000000C3")
    text[0x60 : 0x60 + len(fin)] = fin
    text[0x80] = 0xC3  # language handler stub
    orig = tmp_path / "orig.exe"
    orig.write_bytes(build_pe64_three_sections(bytes(text), b""))
    proj = karyo.create(orig, tmp_path / "orig.ws")

    patched_path = tmp_path / "patched.exe"
    spec = karyo.SehSpec(
        handler_va=HANDLER_VA,
        scopes=(
            karyo.SehScope.finally_(0, 0x10, finally_va=FINALLY_VA),
            karyo.SehScope.except_(0, 0x20, target_va=TARGET_VA),
        ),
    )
    rep = proj.patch_binary(patched_path, functions=[FUNC_VA], seh={FUNC_VA: spec})
    new_va = rep.functions[0].injected_code_va
    assert new_va != FUNC_VA

    patched = karyo.create(patched_path, tmp_path / "patched.ws")
    info = patched.seh_info(new_va)
    assert info is not None and info.kind == "c_specific"
    assert info.handler_va == HANDLER_VA
    assert info.c_scopes is not None and len(info.c_scopes.scopes) == 2
    fin_scope, except_scope = info.c_scopes.scopes
    assert fin_scope.kind == "finally" and fin_scope.handler_va == FINALLY_VA
    assert except_scope.catches_all and except_scope.jump_target_va == TARGET_VA
    assert except_scope.begin_va == new_va and except_scope.end_va == new_va + 0x20

    # Calling the original VA detours into rebuilt code; the fault reaches the emitted __except.
    res = patched.emulate(FUNC_VA, regs={"rcx": 0x1234}, max_insns=1000, snapshot_ranges=[(DATA_VA, 4)])
    assert res.halted_cleanly and res.final_regs["rax"] == 42
    assert res.snapshots[DATA_VA] == b"\x07\x00\x00\x00"
    assert res.exceptions[0]["action"] == "handled"
    assert res.exceptions[0]["handler_va"] == TARGET_VA
