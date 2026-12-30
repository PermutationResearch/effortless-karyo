"""Bitwuzla equivalence verification & symbolic analysis helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from ._native_loader import _native

if TYPE_CHECKING:
    from ._karyo_native import EquivProof as EquivProof
    from ._karyo_native import Witness as Witness
    from .ir import LiftedIR
    from .overlay import OverlayMap
else:
    EquivProof = _native.EquivProof
    Witness = _native.Witness


def verify_equiv(
    ir_a: "LiftedIR",
    ir_b: "LiftedIR",
    overlay: Optional["OverlayMap"] = None,
    fuzz_rounds: int = 64,
    timeout_ms: int = 5000,
    max_loop_iters: int = 4,
) -> EquivProof:
    """Fuzz-then-prove semantic equivalence between two `LiftedIR` modules via Bitwuzla."""
    ov_handle = overlay._handle if overlay is not None else None
    return _native.smt_verify_equiv(
        ir_a._handle,
        ir_b._handle,
        ov_handle,
        fuzz_rounds,
        timeout_ms,
        max_loop_iters,
    )


def solve_branch(
    ir: "LiftedIR",
    block: str,
    take_true: bool = True,
    overlay: Optional["OverlayMap"] = None,
    timeout_ms: int = 1000,
    max_loop_iters: int = 4,
) -> "Witness":
    """Find concrete symbolic inputs that reach the conditional branch in `block` and take it
    toward `take_true`. Returns a `Witness` with `status` (`"sat"`/`"unsat"`/`"unknown"`) and
    `values` keyed by function argument or register name."""
    ov_handle = overlay._handle if overlay is not None else None
    return _native.smt_solve_branch(ir._handle, block, bool(take_true), ov_handle, timeout_ms, max_loop_iters)


def solve_reach(
    ir: "LiftedIR",
    block: str,
    overlay: Optional["OverlayMap"] = None,
    timeout_ms: int = 1000,
    max_loop_iters: int = 4,
) -> "Witness":
    """Find concrete symbolic inputs that reach `block` in the lifted function."""
    ov_handle = overlay._handle if overlay is not None else None
    return _native.smt_solve_reach(ir._handle, block, ov_handle, timeout_ms, max_loop_iters)


def solve_return(
    ir: "LiftedIR",
    value: int,
    overlay: Optional["OverlayMap"] = None,
    timeout_ms: int = 1000,
    max_loop_iters: int = 4,
) -> "Witness":
    """Find concrete symbolic inputs for which the lifted function returns `value`."""
    ov_handle = overlay._handle if overlay is not None else None
    return _native.smt_solve_return(ir._handle, int(value), ov_handle, timeout_ms, max_loop_iters)
