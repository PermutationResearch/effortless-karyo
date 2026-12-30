"""Fail closed on a wrong verdict, the wrong refusal, or any persistent write to history."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest


def _snapshot(project):
    path = Path(project.workspace_dir, "state.sqlite").resolve()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        meta = dict(db.execute("SELECT key, value FROM meta"))
        return {
            "source": meta["sha256"],
            "head": meta["head_commit"],
            "branch": meta["current_branch"],
            "branches": dict(db.execute("SELECT name, commit_id FROM branches")),
            "commits": db.execute("SELECT count(*) FROM commits").fetchone()[0],
            "versions": db.execute("SELECT count(*) FROM function_states").fetchone()[0],
            "parent": db.execute(
                "SELECT parent_id FROM commits WHERE id = ?", (meta["head_commit"],)
            ).fetchone()[0],
            "saved": db.execute(
                "SELECT va, ir_blob_hash, overlay_blob_hash FROM function_states WHERE commit_id = ? ORDER BY va",
                (meta["head_commit"],),
            ).fetchall(),
            "staged": db.execute(
                "SELECT va, ir_blob_hash, overlay_blob_hash FROM working_states ORDER BY va"
            ).fetchall(),
        }


def assert_rejected(project, exp, message, expected, *, reason=None):
    """Prove each proposed edit, then attempt the actual save before context rollback."""
    before = _snapshot(project)
    head = exp.base_commit
    assert before["head"] == project.head == before["branches"]["main"] == head
    assert before["branch"] == exp.branch and before["branches"][exp.branch] == head
    assert before["commits"] == 1 and before["versions"] == 0
    assert [va for va, _, _ in before["staged"]] == sorted(expected)
    proofs = []
    for va, status in expected.items():
        proof = exp.prove_staged(va)
        assert proof.status == status, proof.to_dict()
        assert proof.equivalent == (status == "smt_proven")
        proofs.append({"va": va, "status": status, "reason": proof.reason})

    first = min(expected)
    refusal = reason or expected[first]
    if refusal == "overlay change outside IR proof":
        assert before["staged"][0][2]
    assert _snapshot(project) == before
    with pytest.raises(RuntimeError) as caught:
        exp.commit(message)
    after = _snapshot(project)
    assert str(caught.value) == f"Promotion refused for VA {first}: {refusal}"
    assert after == before and project.head == head
    print("REJECTION_JSON " + json.dumps({
        "before": before, "after": after, "proofs": proofs, "error": str(caught.value),
    }, sort_keys=True))


def _prove_one(project, exp, va):
    before = _snapshot(project)
    assert before["branch"] == exp.branch
    assert before["head"] == exp.base_commit == project.head == before["branches"]["main"]
    assert before["branches"][exp.branch] == before["head"]
    assert len(before["staged"]) == 1 and before["staged"][0][0] == va
    assert before["staged"][0] not in before["saved"]
    proof = exp.prove_staged(va)
    assert _snapshot(project) == before
    return before, proof


def _record_save(before, proof, after, error=None):
    print("SAVE_JSON " + json.dumps({
        "before": before, "after": after, "status": proof.status,
        "equivalent": proof.equivalent, "reason": proof.reason, "error": error,
    }, sort_keys=True))


def assert_proven_save(project, exp, va, message):
    """Require a single child of HEAD with the exact staged row and no residual draft."""
    before, proof = _prove_one(project, exp, va)
    assert proof.status == "smt_proven" and proof.equivalent, proof.to_dict()
    child = exp.commit(message)
    after = _snapshot(project)
    assert child != before["head"] and after["parent"] == before["head"]
    assert after["head"] == project.head == after["branches"]["main"] == child
    assert after["branch"] == "main" and after["branches"][exp.branch] == child
    assert after["commits"] == before["commits"] + 1
    expected = [row for row in before["saved"] if row[0] != va] + before["staged"]
    assert after["saved"] == sorted(expected) and not after["staged"]
    assert after["versions"] == before["versions"] + len(expected)
    _record_save(before, proof, after)
    return child


def assert_unknown_refused(project, exp, va, message, reason):
    """Observe the failed save before context exit can roll back the experiment."""
    before, proof = _prove_one(project, exp, va)
    assert proof.status == "unknown" and not proof.equivalent, proof.to_dict()
    assert proof.reason == reason
    with pytest.raises(RuntimeError) as caught:
        exp.commit(message)
    after = _snapshot(project)
    assert str(caught.value) == f"Promotion refused for VA {va}: unknown"
    assert before == after and project.head == before["head"]
    _record_save(before, proof, after, str(caught.value))
