"""Acceptance-by-replay for trace-lifted IR.

Lift a concrete execution trace to LLVM IR, fold branches whose untaken arm is
an ``unexplored`` stub so the trace IR is compilable, re-emulate the rebuilt
function on the same input, and report successor-edge coverage of the observed
trace.  A lift that drops an observed edge fails visibly via ``missing_edges``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .types import DifferentialTestResult, EmulationResult, InputCase


@dataclass
class ReplayCaseResult:
    """Outcome of replaying one lifted trace against its own input."""

    passed: bool
    reason: str
    edges_total: int
    edges_covered: int
    missing_edges: Tuple[Tuple[int, int], ...]
    differential: Optional[DifferentialTestResult] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "passed": self.passed,
            "reason": self.reason,
            "edges_total": self.edges_total,
            "edges_covered": self.edges_covered,
            "missing_edges": [[a, b] for a, b in self.missing_edges],
        }
        if self.differential is not None:
            out["differential"] = self.differential.to_dict()
        return out


@dataclass
class ReplayReport:
    """Aggregate replay result over multiple inputs."""

    passed: bool
    cases: Tuple[ReplayCaseResult, ...]

    @property
    def edges_total(self) -> int:
        return sum(c.edges_total for c in self.cases)

    @property
    def edges_covered(self) -> int:
        return sum(c.edges_covered for c in self.cases)

    @property
    def missing_edges(self) -> Tuple[Tuple[int, int], ...]:
        return tuple(edge for c in self.cases for edge in c.missing_edges)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "edges_total": self.edges_total,
            "edges_covered": self.edges_covered,
            "missing_edges": [[a, b] for a, b in self.missing_edges],
            "cases": [c.to_dict() for c in self.cases],
        }


def _bb_va(name: str) -> Optional[int]:
    if not name.startswith("bb_"):
        return None
    try:
        return int(name[3:], 16)
    except ValueError:
        return None


def trace_edges(project: Any, emu: EmulationResult) -> Set[Tuple[int, int]]:
    """Successor edges ``(block_va, successor_va)`` observed in a concrete trace."""
    cfg = project.build_trace_cfg(emu)
    return {(bb.start_va, succ) for bb in cfg.blocks.values() for succ in bb.successors}


def lifted_edges(ir: Any) -> Set[Tuple[int, int]]:
    """Observed-trace-address edges present in lifted IR.

    Edges routed through internal lift helper blocks (``intra_cont``, ``inst_next``,
    ``cmov_body``, ...) are collapsed so only ``bb_<va>`` boundaries are compared.
    """
    blocks = {b.name: b for b in ir.blocks}
    edges: Set[Tuple[int, int]] = set()
    for block in blocks.values():
        src = _bb_va(block.name)
        if src is None:
            continue
        seen: Set[str] = set()
        work = list(block.succs)
        while work:
            succ = work.pop()
            if succ in seen:
                continue
            seen.add(succ)
            dst = _bb_va(succ)
            if dst is not None:
                edges.add((src, dst))
                continue
            if succ.split(".")[0] in ("unexplored", "exit"):
                continue
            nxt = blocks.get(succ)
            if nxt is not None:
                work.extend(nxt.succs)
    return edges


def fold_trace_branches(ir: Any) -> int:
    """Fold conditional branches whose one arm leads to an ``unexplored`` stub.

    The remaining arm is the observed trace successor. Returns the number of
    branches folded; the folded ``unexplored`` blocks become unreachable.
    """
    folded = 0
    while True:
        progressed = False
        for block in ir.blocks:
            term = block.terminator
            if term is None or term.opcode != "br" or len(block.succs) != 2:
                continue
            unexp = [s.startswith("unexplored") for s in block.succs]
            if unexp[0] == unexp[1]:
                continue
            # succs order is (true, false); keep the non-unexplored arm.
            if ir.fold_branch(term, unexp[1]):
                folded += 1
                progressed = True
                break
        if not progressed:
            return folded


def _edge_reachable(ir: Any, src: int, dst: int) -> bool:
    """True when the lifted CFG has a path from block ``bb_<src>`` to ``bb_<dst>``.

    A merged trace lift can split a per-trace block at a join point introduced by
    another trace, so an observed edge may become a short path instead of a
    direct successor.
    """
    blocks = {b.name: b for b in ir.blocks}
    start = f"bb_{src:x}"
    goal = f"bb_{dst:x}"
    if start not in blocks or goal not in blocks:
        return False
    seen = {start}
    stack = [start]
    while stack:
        block = blocks.get(stack.pop())
        if block is None:
            continue
        for succ in block.succs:
            if succ == goal:
                return True
            if succ in seen:
                continue
            seen.add(succ)
            if succ in blocks:
                stack.append(succ)
    return False


def _normalize_case(
    input_case: Union[InputCase, Dict[str, int], None],
    compare_mem: Optional[Sequence[Tuple[int, int]]],
    compare_regs: Optional[Sequence[str]],
) -> InputCase:
    if input_case is None:
        case = InputCase()
    elif isinstance(input_case, InputCase):
        case = input_case
    elif isinstance(input_case, dict):
        case = InputCase(regs={str(k): int(v) for k, v in input_case.items()})
    else:
        raise TypeError("input_case must be an InputCase, a dict of register values, or None")
    if compare_mem is None and compare_regs is None:
        return case
    return InputCase(
        args=case.args,
        regs=case.regs,
        stack_args=case.stack_args,
        mem=case.mem,
        compare_mem=tuple(compare_mem) if compare_mem is not None else case.compare_mem,
        compare_regs=tuple(compare_regs) if compare_regs is not None else case.compare_regs,
    )


def replay_trace(
    project: Any,
    fn_or_va: Any,
    input_case: Union[InputCase, Dict[str, int], None] = None,
    *,
    lift_kwargs: Optional[Dict[str, Any]] = None,
    cleanup_pipeline: str = "simplifycfg,dce",
    max_insns: int = 100000,
    compare_mem: Optional[Sequence[Tuple[int, int]]] = None,
    compare_regs: Optional[Sequence[str]] = None,
) -> ReplayCaseResult:
    """Lift one concrete trace, rebuild it, and verify replay on the same input."""
    case = _normalize_case(input_case, compare_mem, compare_regs)
    va = project._resolve_va(fn_or_va)
    emu = project.emulate(va, input_case=case, max_insns=max_insns, record_trace=True)
    if not emu.halted_cleanly:
        return ReplayCaseResult(False, f"emulation did not halt cleanly: {emu.error}", 0, 0, (), None)

    observed = trace_edges(project, emu)
    ir = project.lift_trace_cfg(va, emu, **(lift_kwargs or {}))
    ok, err = ir.verify()
    if not ok:
        return ReplayCaseResult(
            False, f"lifted IR failed verification: {err}", len(observed), 0, tuple(sorted(observed)), None
        )

    fold_trace_branches(ir)
    lifted = lifted_edges(ir)
    covered = observed & lifted
    missing = tuple(sorted(observed - lifted))
    if cleanup_pipeline:
        ir.run_passes(cleanup_pipeline)

    diff: Optional[DifferentialTestResult] = None
    reason = ""
    try:
        diff = project.func(va).verify_by_emulation(candidate=ir, inputs=[case], max_insns=max_insns)
    except Exception as exc:  # compile/link refusal (e.g. a remaining unexplored intrinsic)
        reason = f"replay compilation/emulation failed: {exc}"
    if diff is not None and not reason and not diff.passed:
        reason = diff.reason

    passed = bool(diff is not None and diff.passed and not missing and not emu.trace_truncated)
    if missing and not reason:
        reason = f"lifted IR is missing {len(missing)} observed trace edge(s)"
    if emu.trace_truncated and not reason:
        reason = "original trace was truncated"
    return ReplayCaseResult(
        passed=passed,
        reason=reason,
        edges_total=len(observed),
        edges_covered=len(covered),
        missing_edges=missing,
        differential=diff,
    )


def replay_cases(
    project: Any,
    fn_or_va: Any,
    inputs: Iterable[Union[InputCase, Dict[str, int]]],
    **kwargs: Any,
) -> ReplayReport:
    """Run :func:`replay_trace` for each input and aggregate the results."""
    cases = tuple(replay_trace(project, fn_or_va, inp, **kwargs) for inp in inputs)
    return ReplayReport(passed=all(c.passed for c in cases), cases=cases)


@dataclass
class CorpusReplayReport:
    """Outcome of lifting the union of several traces into one function IR."""

    passed: bool
    reason: str
    inputs_total: int
    edges_total: int
    edges_covered: int
    missing_edges: Tuple[Tuple[int, int], ...]
    folded_branches: int
    differential: Optional[DifferentialTestResult] = None
    ir: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "passed": self.passed,
            "reason": self.reason,
            "inputs_total": self.inputs_total,
            "edges_total": self.edges_total,
            "edges_covered": self.edges_covered,
            "missing_edges": [[a, b] for a, b in self.missing_edges],
            "folded_branches": self.folded_branches,
        }
        if self.differential is not None:
            out["differential"] = self.differential.to_dict()
        return out


def _unmapped_sentinel(project: Any) -> int:
    """A VA outside the project image used to separate trace PC lists."""
    base = int(getattr(project, "image_base", 0))
    candidates = [0, 1, 2]
    if base > 0x1000:
        candidates.insert(0, base - 0x1000)
    for cand in candidates:
        try:
            data = project.read_bytes(int(cand), 1)
        except Exception:
            return int(cand)
        if not data:
            return int(cand)
    return 0xFFFFFFFFFFFFFFFF


def replay_corpus(
    project: Any,
    fn_or_va: Any,
    inputs: Iterable[Union[InputCase, Dict[str, int], None]],
    *,
    lift_kwargs: Optional[Dict[str, Any]] = None,
    cleanup_pipeline: str = "simplifycfg,dce",
    max_insns: int = 100000,
    compare_mem: Optional[Sequence[Tuple[int, int]]] = None,
    compare_regs: Optional[Sequence[str]] = None,
) -> CorpusReplayReport:
    """Lift the union of several traces into one IR and replay every input.

    Every input is emulated to collect its concrete trace; the union CFG keeps
    all observed paths and edges, lifts once, folds any remaining untaken
    ``unexplored`` arm, rebuilds the function, and checks that the rebuilt
    function reproduces the original on all inputs.
    """
    cases = [_normalize_case(inp, compare_mem, compare_regs) for inp in inputs]
    if not cases:
        return CorpusReplayReport(True, "", 0, 0, 0, (), 0, None)

    va = project._resolve_va(fn_or_va)
    sentinel = _unmapped_sentinel(project)
    merged_pcs: List[int] = []
    extra_edges: Dict[int, List[int]] = {}
    observed: Set[Tuple[int, int]] = set()

    for idx, case in enumerate(cases):
        emu = project.emulate(va, input_case=case, max_insns=max_insns, record_trace=True)
        if not emu.halted_cleanly:
            return CorpusReplayReport(
                False, f"input {idx}: emulation did not halt cleanly: {emu.error}", len(cases), 0, 0, (), 0, None
            )
        if emu.trace_truncated:
            return CorpusReplayReport(False, f"input {idx}: trace truncated", len(cases), 0, 0, (), 0, None)
        if merged_pcs:
            merged_pcs.append(sentinel)
        merged_pcs.extend(emu.executed_pcs)
        for src, dsts in (getattr(emu, "observed_indirect_edges", None) or {}).items():
            lst = extra_edges.setdefault(int(src), [])
            for dst in dsts:
                if int(dst) not in lst:
                    lst.append(int(dst))
        observed |= trace_edges(project, emu)

    ir = project.lift_trace_cfg(va, merged_pcs, extra_edges=extra_edges or None, **(lift_kwargs or {}))
    ok, err = ir.verify()
    if not ok:
        return CorpusReplayReport(
            False,
            f"lifted IR failed verification: {err}",
            len(cases),
            len(observed),
            0,
            tuple(sorted(observed)),
            0,
            None,
            ir,
        )

    folded = fold_trace_branches(ir)
    missing_set = {edge for edge in observed if not _edge_reachable(ir, edge[0], edge[1])}
    missing = tuple(sorted(missing_set))
    covered = observed - missing_set
    if cleanup_pipeline:
        ir.run_passes(cleanup_pipeline)

    diff: Optional[DifferentialTestResult] = None
    reason = ""
    try:
        diff = project.func(va).verify_by_emulation(candidate=ir, inputs=cases, max_insns=max_insns)
    except Exception as exc:  # compile/link refusal (e.g. a remaining unexplored intrinsic)
        reason = f"corpus replay compilation/emulation failed: {exc}"
    if diff is not None and not reason and not diff.passed:
        reason = diff.reason
    if missing and not reason:
        reason = f"lifted IR is missing {len(missing)} observed trace edge(s)"

    passed = bool(diff is not None and diff.passed and not missing)
    return CorpusReplayReport(
        passed=passed,
        reason=reason,
        inputs_total=len(cases),
        edges_total=len(observed),
        edges_covered=len(covered),
        missing_edges=missing,
        folded_branches=folded,
        differential=diff,
        ir=ir,
    )
