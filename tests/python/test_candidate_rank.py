"""Gate-owned proof/patch records and the caller-side Pareto ranker."""

from __future__ import annotations

import importlib.util
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

import karyo
from test_extracted_vm_regressions import _build_pe64_with_reloc_and_pdata

VA = 0x140001000
CODE = bytes.fromhex("488d4105c3")  # lea rax, [rcx+5]; ret


def _fixture(tmp_path: Path, code: bytes = CODE) -> Path:
    text = bytearray(b"\xCC" * 0x400)
    text[: len(code)] = code
    pe = bytearray(
        _build_pe64_with_reloc_and_pdata(
            bytes(text),
            b"\x00" * 0x200,
            pdata_entries=[(0x1000, 0x1010, 0x2010)],
            pdata_rva=0x1800,
        )
    )
    pe[0x1010:0x1014] = bytes([1, 0, 0, 0])  # version-1 leaf UNWIND_INFO
    exe = tmp_path / "leaf.exe"
    exe.write_bytes(pe)
    return exe


def _db(project) -> Path:
    return Path(project.workspace_dir, "state.sqlite").resolve()


def _patch_rows(project):
    with closing(sqlite3.connect(_db(project).as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(
            "SELECT commit_id, va, proof_ms, proof_config, patch_bytes, section_bytes, patch_sites "
            "FROM patch_records ORDER BY patch_bytes, commit_id"
        ).fetchall()


def _load_ranker():
    path = Path(__file__).resolve().parents[2] / "scripts" / "rank_candidates.py"
    spec = importlib.util.spec_from_file_location("rank_candidates", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_caller_metrics_cannot_plant_gate_fields(tmp_path: Path) -> None:
    project = karyo.create(_fixture(tmp_path), tmp_path / "ws")
    root = project.head
    with project.experiment("plant") as exp:
        project.func(VA).lift()
        assert exp.prove_staged(VA).status == "smt_proven"
        with pytest.raises(RuntimeError, match="reserved metrics key"):
            exp.commit("plant", {"proof_ms": 0, "patch_bytes": 0})
    assert project.head == root
    assert _patch_rows(project) == []


def test_proven_siblings_record_distinct_patch_bytes_and_rank(tmp_path: Path) -> None:
    project = karyo.create(_fixture(tmp_path), tmp_path / "ws")
    root = project.head

    with project.experiment("compact") as exp:
        project.func(VA).lift()
        assert exp.prove_staged(VA).status == "smt_proven"
        compact = exp.commit("compact")
        project.patch_binary(tmp_path / "compact.exe", [VA])

    project.checkout(root)
    with project.experiment("unoptimized") as exp:
        project.func(VA).lift(opt_pipeline="")
        assert exp.prove_staged(VA).status == "smt_proven"
        bloated = exp.commit("unoptimized")
        project.patch_binary(tmp_path / "bloated.exe", [VA])

    rows = _patch_rows(project)
    assert len(rows) == 2
    assert {row[0] for row in rows} == {compact, bloated}
    assert rows[0][3] == rows[1][3] != ""
    assert rows[0][4] != rows[1][4], rows
    assert rows[0][6] == rows[1][6] == 1
    assert all(row[2] >= 0 and row[5] is not None for row in rows)

    with closing(sqlite3.connect(_db(project).as_uri() + "?mode=ro", uri=True)) as db:
        parents = dict(db.execute("SELECT id, parent_id FROM commits WHERE id IN (?, ?)", (compact, bloated)))
    assert parents == {compact: root, bloated: root}

    ranker = _load_ranker()
    records = ranker.load_records(project.workspace_dir)
    assert len(records) == 2
    report = ranker.rank(records)
    front_ids = {record["commit_id"] for record in report["front"]}
    assert front_ids == {compact}, report
    assert report == ranker.rank(records)
    assert report == ranker.rank(ranker.load_records(project.workspace_dir))


def test_failed_candidate_adds_no_record_and_cannot_enter_front(tmp_path: Path) -> None:
    project = karyo.create(_fixture(tmp_path), tmp_path / "ws")
    wrong = karyo.module_from_ir(
        project.func(VA).lift().text.replace("add i64 %rcx, 5", "add i64 %rcx, 6"),
        arch="x86_64",
        entry_va=VA,
    )
    root = project.head
    with project.experiment("failed") as exp:
        project.func(VA).replace_ir(wrong)
        proof = exp.prove_staged(VA)
        assert proof.status == "counterexample_found", proof.to_dict()
        assert not proof.equivalent
        with pytest.raises(RuntimeError):
            exp.commit("failed")
    assert project.head == root
    assert _patch_rows(project) == []
    ranker = _load_ranker()
    assert ranker.rank(ranker.load_records(project.workspace_dir))["front"] == []


def test_unknown_candidate_adds_no_record_and_cannot_enter_front(tmp_path: Path) -> None:
    loop_code = bytes.fromhex("31c04883c0014839c872f8c3")  # xor eax,eax; loop: add rax,1; cmp rax,rcx; jb loop; ret
    project = karyo.create(_fixture(tmp_path, loop_code), tmp_path / "ws")
    root = project.head
    with project.experiment("unknown") as exp:
        project.func(VA).lift(opt_pipeline="")
        proof = exp.prove_staged(VA)
        assert proof.status == "unknown", proof.to_dict()
        assert not proof.equivalent
        assert "Loop unrolling bound exceeded" in proof.reason
        with pytest.raises(RuntimeError, match="unknown"):
            exp.commit("unknown")
    assert project.head == root
    assert _patch_rows(project) == []
    ranker = _load_ranker()
    assert ranker.rank(ranker.load_records(project.workspace_dir))["front"] == []



def test_reopen_requires_fresh_proof_and_scope_changes_config(tmp_path: Path) -> None:
    project = karyo.create(_fixture(tmp_path), tmp_path / "ws")
    with project.experiment("first") as exp:
        project.func(VA).lift()
        assert exp.prove_staged(VA, 4).status == "smt_proven"
        first = exp.commit("first")
        project.patch_binary(tmp_path / "first.exe", [VA])

    reopened = karyo.open(tmp_path / "ws")
    assert reopened.head == first
    with reopened.experiment("fresh") as exp:
        reopened.func(VA).lift(opt_pipeline="")
        with pytest.raises(RuntimeError, match="missing proof"):
            exp.commit("no proof")
        assert reopened.head == first
        proof = exp.prove_staged(VA, 5)
        assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
        second = exp.commit("fresh")
        reopened.patch_binary(tmp_path / "second.exe", [VA])

    with closing(sqlite3.connect(_db(project).as_uri() + "?mode=ro", uri=True)) as db:
        rows = dict(db.execute(
            "SELECT commit_id, proof_config FROM patch_records WHERE va = ? AND commit_id IN (?, ?)",
            (VA, first, second),
        ))
    assert set(rows) == {first, second}
    assert rows[first] != rows[second]
