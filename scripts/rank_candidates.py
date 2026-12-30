#!/usr/bin/env python3
"""Read-only Pareto ranker for committed, gate-proven Karyo candidates.

This stays outside the gate: the gate writes proof and patch measurements into
SQLite, and this script only reads committed records.  Only candidates with a
gate-written proof config and recorded patch footprint are considered.  Ranking
groups by function VA and proof-config hash so different proof setups never
compete.  Dominance uses instruction/intrinsic/indirect-branch counts and
`patch_bytes`; `proof_ms` breaks exact ties.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

AXES = ("insn_count", "intrinsic_count", "indirect_br_count", "patch_bytes")


def _database_path(workspace: str | Path) -> Path:
    path = Path(workspace)
    if path.is_dir():
        path = path / "state.sqlite"
    return path.resolve()


def load_records(workspace: str | Path) -> list[dict[str, Any]]:
    """Read committed candidate records without loading or modifying the workspace."""
    db_path = _database_path(workspace)
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        rows = db.execute(
            """
            SELECT p.commit_id, p.va, p.proof_ms, p.proof_config,
                   p.patch_bytes, p.section_bytes, p.patch_sites,
                   f.insns, f.intrinsics, f.indirect_brs
            FROM patch_records p
            JOIN commits c ON c.id = p.commit_id
            JOIN function_states f ON f.commit_id = p.commit_id AND f.va = p.va
            WHERE p.proof_config <> ''
              AND p.patch_bytes IS NOT NULL
              AND p.section_bytes IS NOT NULL
              AND p.patch_sites IS NOT NULL
            ORDER BY p.va, p.proof_config, p.commit_id
            """
        ).fetchall()
    return [
        {
            "commit_id": row[0],
            "va": row[1],
            "proof_ms": row[2],
            "proof_config": row[3],
            "patch_bytes": row[4],
            "section_bytes": row[5],
            "patch_sites": row[6],
            "insn_count": row[7],
            "intrinsic_count": row[8],
            "indirect_br_count": row[9],
        }
        for row in rows
    ]


def _dominates(a: dict[str, Any], b: dict[str, Any]) -> bool:
    axes_a = tuple(a[axis] for axis in AXES)
    axes_b = tuple(b[axis] for axis in AXES)
    if all(x <= y for x, y in zip(axes_a, axes_b)) and any(x < y for x, y in zip(axes_a, axes_b)):
        return True
    if axes_a == axes_b:
        return a["proof_ms"] < b["proof_ms"]
    return False


def rank(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the non-dominated candidates for each (VA, proof_config) group."""
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for record in records:
        groups.setdefault((record["va"], record["proof_config"]), []).append(record)
    front: list[dict[str, Any]] = []
    for key in sorted(groups):
        group = groups[key]
        for candidate in group:
            if any(_dominates(other, candidate) for other in group if other is not candidate):
                continue
            front.append(candidate)
    front.sort(key=lambda r: (r["va"], r["proof_config"], r["commit_id"]))
    return {"axes": list(AXES), "tie_breaker": "proof_ms", "front": front}


def main() -> int:
    parser = argparse.ArgumentParser(description="Rank committed Karyo candidates from SQLite.")
    parser.add_argument("workspace", help="Karyo workspace directory or state.sqlite path")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()
    report = rank(load_records(args.workspace))
    print(json.dumps(report, indent=2 if args.pretty else None, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
