"""Ground-truth corpus: tiny clean-room C snippets -> one-PT_LOAD x86-64 ELF.

Covers minimal ELF loading (first rung), lifter/SMT witnesses, concrete
emulation, and transform/prove/patch/re-emulate against independent expected
values. The generator lives in `ftlolc_corpus.py`; semantics are 64-bit cells.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

import karyo
from karyo import smt

import ftlolc_corpus as corpus

WIN64_REGS = ("rcx", "rdx", "r8", "r9")


def _input_case(values: dict[str, int]) -> karyo.InputCase:
    return karyo.InputCase(args=[int(values.get(reg, 0)) for reg in WIN64_REGS])


def _emulate(fn: karyo.Function, values: dict[str, int]):
    return fn.emulate(regs={reg: int(values.get(reg, 0)) for reg in WIN64_REGS})


def _lift_with_helpers(proj: karyo.Project, va: int, meta: dict):
    fn = proj.func(va)
    ir = fn.lift(opt_pipeline="mem2reg,instcombine,dce")
    for helper in meta.get("helpers", []):
        helper_va = meta["_addrs"][helper]
        proj.add_function(helper_va, f"__karyo_va_{helper_va:x}", 0)
        helper_ir = proj.func(helper_va).lift(opt_pipeline="mem2reg,instcombine,dce")
        ir.link(helper_ir, internalize=True, always_inline=True)
    if meta.get("helpers"):
        ir.run_passes("always-inline,mem2reg,instcombine<max-iterations=4>,dce")
    return fn, ir


@pytest.mark.parametrize("name", sorted(corpus.CORPUS))
def test_elf_corpus_ground_truth(name: str, tmp_path: Path) -> None:
    elf, addrs, meta = corpus.build_snippet(name)
    meta = {**meta, "_addrs": addrs}
    exe = tmp_path / f"{name}.elf"
    exe.write_bytes(elf)

    proj = karyo.create(exe, tmp_path / "ws", discover_functions=False)
    assert proj.arch == "x86_64"
    assert proj.entry_point == addrs[meta["entry"]]
    assert len(proj.sections) == 1
    assert proj.sections[0]["va"] == corpus.LOAD_VA
    assert proj.read_bytes(addrs[meta["entry"]], 1) == bytes([elf[corpus.HDR]])

    va = addrs[meta["entry"]]
    fn, ir = _lift_with_helpers(proj, va, meta)

    # Ground truth: the emitted binary's own emulation matches source expectations.
    for arg, expected in meta["probes"].items():
        emu = _emulate(fn, {"rcx": arg})
        assert emu.halted_cleanly, emu.error
        assert emu.final_regs.get("rax") == expected

    # Witness queries are replayed in the emulator against the same expected results.
    witness_cases = [_input_case({"rcx": arg}) for arg in meta["probes"]]
    if name == "branch":
        branch_blocks = [b for b in ir.blocks if len(b.succs) == 2]
        assert len(branch_blocks) == 1
        for take_true, expected in ((True, 1), (False, 0)):
            w = smt.solve_branch(ir, branch_blocks[0].name, take_true=take_true)
            assert w.status == "sat" and w.satisfiable, w.to_dict()
            emu = _emulate(fn, w.values)
            assert emu.halted_cleanly, emu.error
            assert emu.final_regs.get("rax") == expected
            witness_cases.append(_input_case(w.values))

    for target_return in meta["returns"]:
        w = smt.solve_return(ir, target_return)
        assert w.status == "sat" and w.satisfiable, w.to_dict()
        emu = _emulate(fn, w.values)
        assert emu.halted_cleanly, emu.error
        assert emu.final_regs.get("rax") == target_return
        witness_cases.append(_input_case(w.values))

    # Transform, prove (where bounded), patch into a synthetic PE, and re-emulate.
    transformed = ir.clone()
    transformed.run_passes("instcombine<max-iterations=4>,simplifycfg,dce")
    assert transformed.text != ir.text
    proof = smt.verify_equiv(ir, transformed, timeout_ms=1000 if name in ("dyn_array", "ptr_dyn") else 5000)
    if name == "loop":
        assert proof.status == "unknown" and "Loop unrolling bound exceeded" in proof.reason
    elif name in ("dyn_array", "ptr_dyn"):
        # Dynamic frame-index array loads exceed the SMT budget; replay coverage is the acceptance gate.
        assert proof.status != "counterexample_found", proof.to_dict()
    else:
        assert proof.equivalent and proof.status == "smt_proven", proof.to_dict()

    diff = fn.verify_by_emulation(candidate=transformed, inputs=witness_cases)
    assert diff.passed, f"{diff.reason}: {diff.results}"
    assert diff.vectors_tested == len(witness_cases)
    assert diff.instructions_total > 0
    assert diff.instructions_covered > 0
    assert diff.fully_covered, diff.to_dict()
    assert diff.coverage_percent == 100.0
    assert sum(r.new_instructions for r in diff.results) == diff.instructions_covered

    if name == "branch":
        partial = fn.verify_by_emulation(
            candidate=transformed, inputs=[_input_case({"rcx": 0})]
        )
        assert partial.passed and not partial.fully_covered
        assert 0 < partial.instructions_covered < partial.instructions_total
        assert partial.coverage_percent < 100.0


def test_elf_first_rung_rejects_non_single_rwx_load(tmp_path: Path) -> None:
    elf, _, _ = corpus.build_snippet("branch")
    bad_flags = bytearray(elf)
    struct.pack_into("<I", bad_flags, 64 + 4, 5)  # RX instead of RWX
    bad_path = tmp_path / "rx.elf"
    bad_path.write_bytes(bad_flags)
    with pytest.raises(RuntimeError, match="first rung supports one RWX PT_LOAD"):
        karyo.create(bad_path, tmp_path / "ws_bad", discover_functions=False)

    bad_phnum = bytearray(elf)
    struct.pack_into("<H", bad_phnum, 56, 2)
    bad_ph_path = tmp_path / "phnum2.elf"
    bad_ph_path.write_bytes(bad_phnum)
    with pytest.raises(RuntimeError, match="one PT_LOAD with no section headers"):
        karyo.create(bad_ph_path, tmp_path / "ws_ph", discover_functions=False)
