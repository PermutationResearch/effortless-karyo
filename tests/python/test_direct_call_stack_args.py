"""Static x64 lifter must forward Win64 stack arguments on direct calls."""

from __future__ import annotations

import karyo


def test_static_direct_call_forwards_fifth_stack_argument(tmp_path) -> None:
    code = bytearray(b"\xCC" * 0x40)
    # caller: sub rsp,0x28; mov [rsp+0x20],0x1234; call callee; add rsp,0x28; ret
    caller = bytes.fromhex(
        "48 83 EC 28"
        "C7 44 24 20 34 12 00 00"
        "E8 0F 00 00 00"
        "48 83 C4 28 C3"
    )
    # callee at +0x20: mov eax,[rsp+0x28]; ret (reads the Win64 fifth arg)
    callee = bytes.fromhex("8B 44 24 28 C3")
    code[:len(caller)] = caller
    code[0x20:0x20 + len(callee)] = callee

    proj = karyo.from_raw_code("x86_64", 0x140000000, 0x140001000, bytes(code), tmp_path / "ws")
    fn = proj.func(0x140001000)
    ir = fn.lift(opt_pipeline="mem2reg,instcombine,dce")
    assert "declare i64 @__karyo_va_140001020(i64, i64, i64, i64, i64)" in ir.text, ir.text

    diff = fn.verify_by_emulation(candidate=ir, inputs=[karyo.InputCase(args=[])])
    assert diff.passed, diff.reason
    assert diff.results[0].expected_ret == 0x1234
    assert diff.results[0].actual_ret == 0x1234
