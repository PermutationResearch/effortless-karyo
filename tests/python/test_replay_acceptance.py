"""Acceptance by replay: lift trace IR, rebuild, re-emulate, check edge coverage."""

from __future__ import annotations

from pathlib import Path

import karyo
from test_phase4_vm_devirt_e2e import build_pe64_three_sections

VA = 0x140001000

BRANCH_CODE = (
    b"\x48\x85\xC9"        # test rcx, rcx
    b"\x74\x05"            # je +5 -> 0x14000100A
    b"\x89\xC8"            # mov eax, ecx
    b"\xC3"                # ret
    b"\x90\x90"            # nop; nop
    b"\xB8\x07\x00\x00\x00"  # mov eax, 7
    b"\xC3"                # ret
)

LOOP_CODE = (
    b"\x31\xC0"            # xor eax, eax
    b"\x48\x85\xC9"        # test rcx, rcx
    b"\x74\x07"            # je +7 -> 0x14000100E
    b"\x01\xC8"            # add eax, ecx
    b"\x48\xFF\xC9"        # dec rcx
    b"\xEB\xF4"            # jmp -12 -> 0x140001002
    b"\xC3"                # ret
)

STORE_CODE = (
    b"\x48\x89\x0A"        # mov [rdx], rcx
    b"\x89\xC8"            # mov eax, ecx
    b"\xC3"                # ret
)


def _project(tmp_path: Path, name: str, code: bytes) -> karyo.Project:
    exe = tmp_path / f"{name}.exe"
    exe.write_bytes(build_pe64_three_sections(code, b""))
    return karyo.create(exe, tmp_path / f"ws_{name}")


def test_replay_branch_both_paths(tmp_path: Path) -> None:
    proj = _project(tmp_path, "branch", BRANCH_CODE)
    report = karyo.replay_cases(proj, VA, [{"rcx": 5}, {"rcx": 0}])
    assert report.passed, report.to_dict()
    assert report.edges_total > 0
    assert report.edges_covered == report.edges_total
    assert report.missing_edges == ()
    assert [c.differential.passed for c in report.cases] == [True, True]
    # Nonzero takes fallthrough (mov eax, ecx); zero takes the je target (mov eax, 7).
    assert report.cases[0].differential.results[0].patched_halted
    assert report.cases[1].differential.results[0].patched_halted


def test_replay_loop_covers_back_and_exit_edges(tmp_path: Path) -> None:
    proj = _project(tmp_path, "loop", LOOP_CODE)
    result = karyo.replay_trace(proj, VA, {"rcx": 3})
    assert result.passed, result.to_dict()
    assert result.missing_edges == ()
    assert result.edges_total >= 4
    assert result.edges_covered == result.edges_total


def test_replay_zero_loop_folds_untaken_arm(tmp_path: Path) -> None:
    proj = _project(tmp_path, "loop0", LOOP_CODE)
    result = karyo.replay_trace(proj, VA, {"rcx": 0})
    assert result.passed, result.to_dict()
    assert result.missing_edges == ()


def test_replay_compares_memory_writes(tmp_path: Path) -> None:
    proj = _project(tmp_path, "store", STORE_CODE)
    buf = 0x140003000
    case = karyo.InputCase(
        regs={"rcx": 0x11223344, "rdx": buf},
        compare_mem=[(buf, 8)],
    )
    result = karyo.replay_trace(proj, VA, case)
    assert result.passed, result.to_dict()
    assert result.differential.passed
    # The compare buffer was actually captured and written by the original run.
    emu = proj.emulate(VA, input_case=case)
    assert emu.snapshots[buf][:4] == bytes.fromhex("44332211")


def test_lifted_edges_reports_dropped_observed_edge(tmp_path: Path) -> None:
    proj = _project(tmp_path, "drop", LOOP_CODE)
    va = VA
    emu = proj.emulate(va, regs={"rcx": 3})
    assert emu.halted_cleanly
    observed = karyo.replay.trace_edges(proj, emu)
    ir = proj.lift_trace_cfg(va, emu)
    assert observed <= karyo.replay.lifted_edges(ir)

    # Drop the conditional takeover edge by folding the observed branch to its
    # other arm (the loop body). The lifted CFG no longer contains the exit edge.
    branch = next(b for b in ir.blocks if b.name == "bb_140001002")
    assert ir.fold_branch(branch.terminator, False)
    missing = observed - karyo.replay.lifted_edges(ir)
    assert (va + 0x2, va + 0xE) in missing

def test_replay_corpus_merges_both_branch_paths(tmp_path: Path) -> None:
    proj = _project(tmp_path, "branch_corpus", BRANCH_CODE)
    report = karyo.replay_corpus(proj, VA, [{"rcx": 5}, {"rcx": 0}])
    assert report.passed, report.to_dict()
    assert report.inputs_total == 2
    assert report.edges_total == report.edges_covered > 0
    assert report.missing_edges == ()
    assert report.folded_branches == 0
    assert report.differential is not None
    assert len(report.differential.results) == 2
    assert all(r.orig_halted and r.patched_halted for r in report.differential.results)


def test_replay_corpus_partial_coverage_folds_unexplored_arm(tmp_path: Path) -> None:
    proj = _project(tmp_path, "branch_partial", BRANCH_CODE)
    report = karyo.replay_corpus(proj, VA, [{"rcx": 5}])
    assert report.passed, report.to_dict()
    assert report.folded_branches >= 1
    assert report.missing_edges == ()


def test_replay_corpus_loop_covers_back_edge_and_exit(tmp_path: Path) -> None:
    proj = _project(tmp_path, "loop_corpus", LOOP_CODE)
    report = karyo.replay_corpus(proj, VA, [{"rcx": 3}, {"rcx": 0}])
    assert report.passed, report.to_dict()
    assert report.edges_total == report.edges_covered >= 4
    assert report.missing_edges == ()


def test_replay_corpus_memory_compare_on_multiple_inputs(tmp_path: Path) -> None:
    proj = _project(tmp_path, "store_corpus", STORE_CODE)
    buf = 0x140003000
    inputs = [
        karyo.InputCase(regs={"rcx": 0x11223344, "rdx": buf}, compare_mem=[(buf, 8)]),
        karyo.InputCase(regs={"rcx": 0x55667788, "rdx": buf}, compare_mem=[(buf, 8)]),
    ]
    report = karyo.replay_corpus(proj, VA, inputs)
    assert report.passed, report.to_dict()
    assert report.differential is not None
    assert len(report.differential.results) == 2
    assert report.missing_edges == ()
