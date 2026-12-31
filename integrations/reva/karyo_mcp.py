#!/usr/bin/env python3
"""Small stdio MCP server exposing Karyo inside REVA's optional-MCP sandbox.

REVA mounts its session input volume at /workspace/input.  This bridge accepts
the MCP JSON-RPC subset used by REVA (initialize, ping, tools/list, tools/call)
and calls Karyo's in-process Python API on files in that volume.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (REPO_ROOT / "build" / "python", REPO_ROOT / "python"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

INPUT_ROOT = Path(os.environ.get("KARYO_INPUT_ROOT", "/workspace/input"))
WORKSPACE_ROOT = Path(os.environ.get("KARYO_MCP_WORKSPACE", "/tmp/karyo-mcp"))
SERVER_NAME = "karyo-reva"
SERVER_VERSION = "0.1.0"

_import_error: Optional[str] = None
try:
    import karyo
    from karyo import passes
    from karyo.pe_cleanup import clean_pe
    from karyo.types import InputCase
except Exception as exc:  # pragma: no cover - reported through MCP errors
    _import_error = f"Karyo import failed: {exc}"


def _u64(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not a VA")
    if isinstance(value, str):
        return int(value, 0)
    return int(value)


def _resolve_input(value: Any) -> Path:
    return _resolve_path(value, must_exist=True)


def _resolve_output(value: Any) -> Path:
    return _resolve_path(value, must_exist=False)


def _resolve_path(value: Any, *, must_exist: bool) -> Path:
    if value is None or str(value).strip() == "":
        raise ValueError("path is required")
    path = Path(str(value))
    if not path.is_absolute():
        path = INPUT_ROOT / path
    path = path.resolve()
    root = INPUT_ROOT.resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"path must be inside {root}: {value}") from exc
    if must_exist and not path.is_file():
        raise ValueError(f"file not found in session input: {value}")
    return path


def _open_project(path: Path):
    key = hashlib.sha256(str(path).encode()).hexdigest()[:16]
    workspace = WORKSPACE_ROOT / f"{key}-{uuid.uuid4().hex[:8]}"
    workspace.mkdir(parents=True, exist_ok=True)
    return karyo.create(str(path), str(workspace))


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return _jsonable(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Path):
        return str(value)
    return value


def _case(raw: Any) -> InputCase:
    if raw is None:
        return InputCase()
    if not isinstance(raw, dict):
        raise ValueError("each input must be an object")
    args = list(raw.get("args") or [])
    regs = {str(k): _u64(v) for k, v in (raw.get("regs") or {}).items()}
    stack_args = [_u64(v) for v in (raw.get("stack_args") or [])]
    mem = {}
    for va, data in (raw.get("mem") or {}).items():
        if isinstance(data, str):
            data = bytes.fromhex(data)
        mem[_u64(va)] = bytes(data)
    compare_mem = [(_u64(lo), _u64(hi)) for lo, hi in (raw.get("compare_mem") or [])]
    compare_regs = [str(r) for r in (raw.get("compare_regs") or [])]
    return InputCase(args=args, regs=regs, stack_args=stack_args, mem=mem,
                     compare_mem=compare_mem, compare_regs=compare_regs)


def _pipeline(args: Dict[str, Any]) -> Any:
    if args.get("opt_pipeline") is not None:
        return str(args["opt_pipeline"])
    if args.get("unmutate"):
        return list(passes.DEOBF_SMT_PIPELINE if args.get("smt") else passes.DEOBF_STANDARD_PIPELINE)
    return "mem2reg,instcombine,dce"


def _lift(project, args: Dict[str, Any]):
    fn = project.func(_u64(args["va"]))
    return fn, fn.lift(
        opt_pipeline=_pipeline(args),
        eliminate_dead_flags=bool(args.get("eliminate_dead_flags", True)),
        promote_registers=bool(args.get("promote_registers", True)),
        fold_overlay=bool(args.get("fold_overlay", True)),
        raw_state_abi=bool(args.get("raw_state_abi", False)),
        max_blocks=int(args.get("max_blocks", 4096)),
    )


def _tools() -> List[Dict[str, Any]]:
    path = {"type": "string", "description": "Path inside /workspace/input (relative or absolute)"}
    va = {"type": "string", "description": "Function VA (hex or decimal)"}
    common = {"path": path, "va": va}

    def tool(name, description, props, required=("path",)):
        return {
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": props, "required": list(required)},
        }

    return [
        tool("karyo_info", "Open a Windows PE with Karyo and return architecture, image base, imports/exports and function count.",
             {"path": path}),
        tool("karyo_functions", "List discovered functions in a PE with VA, name, size hint and source.",
             {"path": path, "filter": {"type": "string", "description": "Case-insensitive name or VA fragment"},
              "limit": {"type": "integer", "minimum": 1, "maximum": 5000}}),
        tool("karyo_lift", "Lift one function to verified LLVM IR. Use unmutate=true for the deobfuscation pipeline.",
             {**common,
              "opt_pipeline": {"type": "string", "description": "Comma-separated Karyo pass pipeline"},
              "unmutate": {"type": "boolean"}, "smt": {"type": "boolean"},
              "max_blocks": {"type": "integer", "minimum": 1, "maximum": 65536},
              "raw_state_abi": {"type": "boolean"}, "fold_overlay": {"type": "boolean"},
              "promote_registers": {"type": "boolean"}, "eliminate_dead_flags": {"type": "boolean"}},
             required=("path", "va")),
        tool("karyo_seh", "Read Win64 UNWIND_INFO, C scope tables and MSVC C++ FuncInfo for the function containing VA.",
             {**common}, required=("path", "va")),
        tool("karyo_patch", "Lift one or more functions, compile and patch a new PE into the session input volume.",
             {"path": path,
              "function_vas": {"type": "array", "items": {"type": "string"}, "description": "Function VAs to patch"},
              "out_path": {"type": "string", "description": "Output PE path inside /workspace/input"},
              "unmutate": {"type": "boolean"}, "smt": {"type": "boolean"},
              "opt_pipeline": {"type": "string"}, "max_blocks": {"type": "integer"},
              "erase_sections": {"type": "array", "items": {"type": "string"},
                                 "description": "Optional sections to remove from the patched PE"}},
             required=("path", "function_vas")),
        tool("karyo_clean_pe", "Erase dead PE sections, compact raw data, prune .pdata/relocs and fix headers/checksum.",
             {"path": path, "out_path": {"type": "string"},
              "erase_sections": {"type": "array", "items": {"type": "string"}}},
             required=("path",)),
        tool("karyo_replay", "Lift the union of concrete traces for several inputs, rebuild and re-emulate to check return/memory equivalence and edge coverage.",
             {"path": path, "va": va,
              "inputs": {"type": "array", "items": {"type": "object"},
                         "description": "InputCase objects or register maps; empty means one default input"},
              "opt_pipeline": {"type": "string"}, "unmutate": {"type": "boolean"},
              "max_insns": {"type": "integer", "minimum": 1, "maximum": 10000000}},
             required=("path", "va")),
    ]


def _call(name: str, args: Dict[str, Any]) -> Any:
    if _import_error:
        raise RuntimeError(_import_error)
    if not args or not isinstance(args, dict):
        args = {}
    if name == "karyo_clean_pe":
        src = _resolve_input(args.get("path"))
        out = args.get("out_path")
        out_path = _resolve_output(out) if out else src.with_name(src.stem + ".karyo-clean.exe")
        if out_path.resolve() == src.resolve():
            raise ValueError("out_path must differ from the input path")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = clean_pe(str(src), str(out_path), erase_sections=list(args.get("erase_sections") or []))
        result = _jsonable(report)
        result.pop("data", None)
        result["output_path"] = str(out_path)
        return result

    path = _resolve_input(args.get("path"))
    project = _open_project(path)

    if name == "karyo_info":
        funcs = project.functions
        return {
            "path": str(path),
            "arch": project.arch,
            "image_base": hex(project.image_base),
            "entry_point": hex(project.entry_point),
            "sha256": project.sha256,
            "sections": len(project.sections),
            "imports": len(project.imports),
            "exports": len(project.exports),
            "pdata_entries": len(project.pdata_entries),
            "functions": len(funcs),
            "top_functions": [{"va": hex(f.va), "name": f.name, "size_hint": f.size_hint, "source": f.source}
                              for f in funcs[:50]],
        }

    if name == "karyo_functions":
        needle = str(args.get("filter") or "").strip().lower()
        limit = max(1, min(int(args.get("limit", 1000)), 5000))
        out = []
        for f in project.functions:
            row = {"va": hex(f.va), "name": f.name, "size_hint": f.size_hint, "source": f.source}
            if needle and needle not in f.name.lower() and needle not in row["va"].lower():
                continue
            out.append(row)
            if len(out) >= limit:
                break
        return {"count": len(project.functions), "functions": out, "truncated": len(out) >= limit}

    if name == "karyo_lift":
        fn, ir = _lift(project, args)
        ok, err = ir.verify()
        return {"va": hex(fn.va), "name": fn.name, "verified": ok, "error": err, "ir": ir.text}

    if name == "karyo_seh":
        return _jsonable(project.seh_info(_u64(args["va"])))

    if name == "karyo_patch":
        vas_raw = args.get("function_vas")
        if not isinstance(vas_raw, list) or not vas_raw:
            raise ValueError("function_vas must be a non-empty list")
        irs = []
        for raw in vas_raw:
            sub = dict(args, va=raw)
            _, ir = _lift(project, sub)
            ok, err = ir.verify()
            if not ok:
                raise RuntimeError(f"lift of {raw} failed verification: {err}")
            irs.append(ir)
        out = args.get("out_path")
        out_path = _resolve_output(out) if out else path.with_name(path.stem + ".karyo-patched.exe")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.resolve() == path.resolve():
            raise ValueError("out_path must differ from the input path")
        report = project.patch_binary(str(out_path), functions=irs)
        result = report.to_dict()
        result["output_path"] = str(out_path)
        erase = args.get("erase_sections") or []
        if erase:
            cleaned = clean_pe(str(out_path), str(out_path), erase_sections=list(erase))
            result["clean_pe"] = {k: v for k, v in _jsonable(cleaned).items() if k != "data"}
        return result

    if name == "karyo_replay":
        va = _u64(args["va"])
        raw_inputs = args.get("inputs") or [{}]
        if not isinstance(raw_inputs, list):
            raise ValueError("inputs must be a list")
        cases = [_case(item) for item in raw_inputs]
        lift_kwargs: Dict[str, Any] = {}
        if args.get("opt_pipeline") is not None:
            lift_kwargs["opt_pipeline"] = str(args["opt_pipeline"])
        elif args.get("unmutate"):
            lift_kwargs["opt_pipeline"] = list(passes.DEOBF_STANDARD_PIPELINE)
        report = karyo.replay_corpus(project, va, cases,
                                     lift_kwargs=lift_kwargs or None,
                                     max_insns=int(args.get("max_insns", 100000)))
        return report.to_dict()

    raise ValueError(f"unknown tool: {name}")


def _write(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def _handle(msg: Dict[str, Any]) -> None:
    method = msg.get("method")
    if method == "initialize":
        requested = (msg.get("params") or {}).get("protocolVersion")
        _write({"jsonrpc": "2.0", "id": msg.get("id"), "result": {
            "protocolVersion": requested or "2024-11-05",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }})
        return
    if method in ("notifications/initialized", "notifications/cancelled"):
        return
    if method == "ping":
        _write({"jsonrpc": "2.0", "id": msg.get("id"), "result": {}})
        return
    if method == "tools/list":
        _write({"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": _tools()}})
        return
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            result = _call(str(name), args)
            _write({"jsonrpc": "2.0", "id": msg.get("id"), "result": {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, default=str)}],
                "isError": False,
            }})
        except Exception as exc:
            _write({"jsonrpc": "2.0", "id": msg.get("id"), "result": {
                "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                "isError": True,
            }})
        return
    if msg.get("id") is not None:
        _write({"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": f"Method not found: {method}"}})


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as exc:
            _write({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
            continue
        if isinstance(msg, dict):
            _handle(msg)


if __name__ == "__main__":
    main()
