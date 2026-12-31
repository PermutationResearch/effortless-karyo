"""First-pass probable source-language detection for PE code regions.

Cheap evidence-based hint pass intended to run before lifting. It reads imports,
exports, section names, runtime strings, exception metadata, symbol names, and
per-function disassembly references. Results are probable, not proof: stripped
or heavily obfuscated code often loses the original compiler/runtime markers.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, cast


@dataclass(frozen=True)
class SourceLanguageGuess:
    """Probable source language and compiler for a whole binary."""

    language: str
    compiler: str
    confidence: float
    evidence: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "language": self.language,
            "compiler": self.compiler,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class RegionLanguageGuess(SourceLanguageGuess):
    """Probable source language for one code region (normally a function)."""

    va: int = 0
    end_va: int = 0
    name: str = ""

    def to_dict(self) -> Dict[str, Any]:
        out = super().to_dict()
        out.update({"va": self.va, "end_va": self.end_va, "name": self.name})
        return out


@dataclass(frozen=True)
class SourceLanguageReport:
    """Result of the first-pass source-language classification."""

    binary: SourceLanguageGuess
    regions: Tuple[RegionLanguageGuess, ...] = ()

    def by_va(self, va: int) -> Optional[RegionLanguageGuess]:
        for guess in self.regions:
            if guess.va <= va < guess.end_va or guess.va == va:
                return guess
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "binary": self.binary.to_dict(),
            "regions": [region.to_dict() for region in self.regions],
        }


class _Scores:
    """Small weighted evidence accumulator."""

    def __init__(self) -> None:
        self.languages: Dict[str, float] = defaultdict(float)
        self.compilers: Dict[str, float] = defaultdict(float)
        self.evidence: List[str] = []
        self._seen: set[str] = set()

    def add(
        self,
        language: str,
        weight: float,
        reason: str,
        *,
        compiler: Optional[str] = None,
        compiler_weight: Optional[float] = None,
    ) -> None:
        if language and language != "unknown" and weight > 0:
            self.languages[language] += weight
        if compiler and compiler != "unknown":
            cw = compiler_weight if compiler_weight is not None else (weight * 0.5 if weight > 0 else 0.5)
            if cw > 0:
                self.compilers[compiler] += cw
        key = f"{language}|{compiler}|{reason}"
        if key not in self._seen and reason:
            self._seen.add(key)
            self.evidence.append(reason)

    def merge(self, other: "_Scores") -> None:
        for lang, weight in other.languages.items():
            self.languages[lang] += weight
        for comp, weight in other.compilers.items():
            self.compilers[comp] += weight
        for reason in other.evidence:
            if reason not in self.evidence:
                self.evidence.append(reason)

    @staticmethod
    def _rank(values: Dict[str, float]) -> Tuple[str, float, float]:
        ordered = sorted(values.items(), key=lambda kv: (-kv[1], kv[0]))
        if not ordered:
            return "unknown", 0.0, 0.0
        top_name, top = ordered[0]
        second = ordered[1][1] if len(ordered) > 1 else 0.0
        return top_name, top, second

    def finish(
        self, *, va: int = 0, end_va: int = 0, name: str = "", region: bool = False
    ) -> SourceLanguageGuess:
        comp, _, _ = self._rank(self.compilers)
        if not self.languages or max(self.languages.values()) < MIN_SCORE:
            if comp in ("msvc", "gcc", "clang", "mingw"):
                evidence = tuple((self.evidence + ["compiler/ABI evidence only; C assumed over C++"])[:8])
                if region:
                    return RegionLanguageGuess("c", comp, 0.25, evidence, va=va, end_va=end_va, name=name)
                return SourceLanguageGuess("c", comp, 0.25, evidence)
            return RegionLanguageGuess(
                language="unknown", compiler="unknown", confidence=0.0,
                evidence=tuple(self.evidence[:8]), va=va, end_va=end_va, name=name
            ) if region else SourceLanguageGuess("unknown", "unknown", 0.0, tuple(self.evidence[:8]))
        lang, top, second = self._rank(self.languages)
        if top - second < 0.05:
            language = "unknown"
        else:
            language = lang
        confidence = 0.0 if language == "unknown" else min(0.95, top / (top + second + 1.0))
        evidence = tuple(self.evidence[:8])
        if region:
            return RegionLanguageGuess(
                language=language, compiler=comp, confidence=round(confidence, 2),
                evidence=evidence, va=va, end_va=end_va, name=name
            )
        return SourceLanguageGuess(
            language=language, compiler=comp, confidence=round(confidence, 2), evidence=evidence
        )


MIN_SCORE = 0.35
MAX_SCAN_BYTES = 8 * 1024 * 1024

# (language, compiler, marker bytes, weight, reason)
_MARKERS: Tuple[Tuple[str, str, bytes, float, str], ...] = (
    ("rust", "rustc", b"rustc", 1.2, "rustc marker"),
    ("rust", "", b"rust_panic", 1.2, "rust_panic symbol"),
    ("rust", "", b"rust_backtrace", 0.8, "RUST_BACKTRACE string"),
    ("rust", "", b"core::panicking", 1.2, "Rust core::panicking string"),
    ("rust", "", b"core::fmt", 0.8, "Rust core::fmt string"),
    ("rust", "", b"library/std/src", 1.2, "Rust standard-library source path"),
    ("rust", "", b"rust_eh_personality", 0.8, "rust_eh_personality symbol"),
    ("rust", "", b"alloc::", 0.6, "Rust alloc:: string"),
    ("go", "", b"go.buildid", 1.5, "Go buildid marker"),
    ("go", "", b"runtime.gopanic", 1.5, "Go runtime.gopanic string"),
    ("go", "", b"runtime.main", 0.8, "Go runtime.main string"),
    ("go", "", b"internal/abi", 1.0, "Go internal/abi string"),
    ("go", "", b"golang", 0.8, "Go string"),
    ("delphi", "delphi", b"borland", 1.5, "Borland marker"),
    ("delphi", "delphi", b"embarcadero", 1.5, "Embarcadero marker"),
    ("delphi", "", b"system.sysutils", 1.2, "Delphi System.SysUtils string"),
    ("delphi", "", b"system.pas", 0.8, "Delphi System.pas string"),
    ("csharp", "clr", b"mscorlib", 1.5, ".NET mscorlib string"),
    ("csharp", "clr", b"system.runtime", 1.0, ".NET System.Runtime string"),
    ("csharp", "clr", b"bsjb", 1.5, "CLR metadata signature BSJB"),
    ("c++", "", b".?av", 1.2, "MSVC RTTI type descriptor"),
    ("", "msvc", b"msvcp", 0.8, "MSVC C++ runtime string"),
    ("", "msvc", b"vcruntime", 0.8, "MSVC runtime string"),
    ("", "msvc", b"__security_check_cookie", 0.8, "MSVC security check marker"),
    ("", "gcc", b"gcc: (gnu)", 1.2, "GCC version string"),
    ("", "mingw", b"mingw", 1.0, "Mingw marker"),
    ("c++", "mingw", b"libstdc++", 1.2, "libstdc++ marker"),
    ("c++", "", b"glibcxx", 0.8, "GLIBCXX marker"),
    ("c++", "", b"__gxx_personality", 1.2, "__gxx_personality marker"),
    ("c++", "", b"__cxa_throw", 1.0, "__cxa_throw marker"),
    ("", "clang", b"clang version", 1.5, "Clang version string"),
    ("", "clang", b"clang-", 0.8, "Clang marker"),
    ("swift", "swiftc", b"swiftc", 1.2, "Swift compiler marker"),
    ("swift", "", b"swiftcore", 1.2, "swiftCore marker"),
    ("swift", "", b"swift_bridge", 0.6, "Swift bridge marker"),
)


_IMPORT_RULES: Tuple[Tuple[str, str, str, float, str], ...] = (
    # (substring, language, compiler, weight, reason)
    ("_cxxthrow", "c++", "msvc", 1.5, "MSVC C++ exception import"),
    ("__cxx", "c++", "msvc", 1.0, "MSVC C++ runtime import"),
    ("__cxxframehandler", "c++", "msvc", 1.2, "MSVC C++ frame handler import"),
    ("__gxx_personality", "c++", "gcc", 1.5, "Itanium C++ personality import"),
    ("__cxa_throw", "c++", "", 1.2, "__cxa_throw import"),
    ("__cxa_begin_catch", "c++", "", 0.8, "__cxa_begin_catch import"),
    ("_cor_exemain", "csharp", "clr", 2.0, ".NET _CorExeMain import"),
    ("_cor_dllmain", "csharp", "clr", 2.0, ".NET _CorDllMain import"),
    ("rust_eh_personality", "rust", "rustc", 1.5, "Rust personality import"),
    ("rust_panic", "rust", "rustc", 1.2, "Rust panic import"),
    ("__std_terminate", "c++", "msvc", 0.8, "MSVC terminate import"),
    ("__security_check_cookie", "", "msvc", 0.5, "MSVC security check import"),
    ("__security_cookie", "", "msvc", 0.4, "MSVC security cookie import"),
    ("_except_handler4", "", "msvc", 0.5, "MSVC x86 SEH handler import"),
    ("jni_createjavavm", "java", "jni", 1.5, "JNI import"),
    ("py_initialize", "python", "", 1.2, "CPython API import"),
    ("pyobject", "python", "", 0.5, "CPython object import"),
)


def _safe_attr(obj: Any, name: str, default: Any) -> Any:
    try:
        return getattr(obj, name)
    except Exception:
        return default


def _section_bytes(project: Any) -> bytes:
    """Read up to MAX_SCAN_BYTES from readable sections, preferring data sections."""
    sections = list(_safe_attr(project, "sections", []) or [])
    if not sections:
        return b""
    ordered = sorted(
        sections,
        key=lambda s: (
            0 if "x" not in str(s.get("perm", "")) else 1,
            -int(s.get("virtual_size", 0) or s.get("raw_size", 0) or 0),
        ),
    )
    chunks: List[bytes] = []
    remaining = MAX_SCAN_BYTES
    for sec in ordered:
        if remaining <= 0:
            break
        virtual = int(sec.get("virtual_size", 0) or 0)
        raw = int(sec.get("raw_size", 0) or 0)
        size = min(virtual, raw) if virtual and raw else max(virtual, raw)
        if size <= 0:
            continue
        size = min(size, remaining)
        try:
            chunks.append(project.read_bytes(int(sec["va"]), size))
            remaining -= size
        except Exception:
            continue
    return b"\x00".join(chunks)


def _scan_markers(data: bytes, scores: _Scores) -> None:
    if not data:
        return
    low = data.lower()
    for language, compiler, marker, weight, reason in _MARKERS:
        if marker in low:
            scores.add(language, weight, reason, compiler=compiler or None)


def _global_scores(project: Any) -> _Scores:
    scores = _Scores()
    imports = list(_safe_attr(project, "imports", []) or [])
    exports = list(_safe_attr(project, "exports", []) or [])
    sections = list(_safe_attr(project, "sections", []) or [])

    names: List[str] = []
    for imp in imports:
        if isinstance(imp, dict):
            names.append(str(imp.get("name", "")))
            dll = str(imp.get("dll", "")).lower()
            if dll.startswith(("msvcp", "vcruntime", "ucrtbase")):
                scores.add("", 0.0, f"MSVC runtime DLL {dll}", compiler="msvc", compiler_weight=0.8)
            elif "libstdc++" in dll or "libgcc" in dll:
                scores.add("c++", 0.5, f"GCC runtime DLL {dll}", compiler="gcc", compiler_weight=0.8)
            elif dll.startswith("mscoree"):
                scores.add("csharp", 1.5, "mscoree.dll import", compiler="clr", compiler_weight=1.5)
            elif "swiftcore" in dll:
                scores.add("swift", 1.2, "swiftCore DLL", compiler="swiftc")
            elif "jvm" in dll:
                scores.add("java", 0.8, "jvm.dll import", compiler="jni")
    for exp in exports:
        if isinstance(exp, dict):
            names.append(str(exp.get("name", "")))
    for fn in list(_safe_attr(project, "functions", []) or []):
        names.append(str(getattr(fn, "name", "") or ""))

    seen_names = {name.lower(): name for name in names if name}
    for low, original in seen_names.items():
        for needle, language, compiler, weight, reason in _IMPORT_RULES:
            if needle in low:
                scores.add(language, weight, f"{reason}: {original}", compiler=compiler or None)
        if low.startswith("?") and "@@" in low:
            scores.add("c++", 1.0, f"MSVC mangled symbol: {original}", compiler="msvc")
        elif low.startswith("_r") and len(low) > 6:
            scores.add("rust", 1.2, f"Rust v0 mangled symbol: {original}", compiler="rustc")
        elif re.search(r"_zn.*17h[0-9a-f]{16}e$", low):
            scores.add("rust", 1.3, f"Rust legacy mangled symbol: {original}", compiler="rustc")
        elif low.startswith("_z"):
            scores.add("c++", 0.7, f"Itanium mangled symbol: {original}")
        elif low.startswith(("_$s", "$s")):
            scores.add("swift", 1.2, f"Swift mangled symbol: {original}", compiler="swiftc")
        elif "$qq" in low and ("@" in original):
            scores.add("delphi", 1.2, f"Delphi mangled symbol: {original}", compiler="delphi")

    sec_names = {str(s.get("name", "")).lower() for s in sections if isinstance(s, dict)}
    if ".gopclntab" in sec_names or ".gosymtab" in sec_names or ".note.go.buildid" in sec_names:
        scores.add("go", 3.0, "Go runtime section", compiler="gc", compiler_weight=2.0)
    if ".eh_frame" in sec_names or ".gcc_except_table" in sec_names:
        scores.add("", 0.0, "GCC/Itanium exception section", compiler="gcc", compiler_weight=0.8)
    if ".xdata" in sec_names:
        scores.add("", 0.0, "MSVC xdata section", compiler="msvc", compiler_weight=0.2)
    if "code" in sec_names and "data" in sec_names and ("bss" in sec_names or ".idata" in sec_names):
        scores.add("delphi", 0.8, "Borland/Delphi section layout", compiler="delphi", compiler_weight=0.5)

    _scan_markers(_section_bytes(project), scores)
    return scores


def _import_target_map(project: Any) -> Dict[int, str]:
    targets: Dict[int, str] = {}
    for imp in list(_safe_attr(project, "imports", []) or []):
        if not isinstance(imp, dict):
            continue
        name = str(imp.get("name", "")).lower()
        for key in ("iat_va", "stub_va"):
            va = imp.get(key)
            if va is not None:
                targets[int(va)] = name
    return targets


def _apply_import_name(name_low: str, scores: _Scores, where: str = "") -> None:
    for needle, language, compiler, weight, reason in _IMPORT_RULES:
        if needle in name_low:
            suffix = f" ({where})" if where else ""
            scores.add(language, weight, f"{reason}{suffix}", compiler=compiler or None)


def _function_bounds(project: Any, fn: Any, info: Any, all_funcs: Sequence[Any]) -> Tuple[int, int]:
    va = int(getattr(fn, "va", 0) or 0)
    end = int(getattr(info, "function_end", 0) or 0)
    size_hint = int(getattr(fn, "size_hint", 0) or 0)
    if end <= va and size_hint > 0:
        end = va + size_hint
    if end <= va:
        later = [int(f.va) for f in all_funcs if int(getattr(f, "va", 0) or 0) > va]
        if later:
            end = min(later)
        else:
            for sec in list(_safe_attr(project, "sections", []) or []):
                if not isinstance(sec, dict):
                    continue
                sva = int(sec.get("va", 0) or 0)
                size = max(int(sec.get("virtual_size", 0) or 0), int(sec.get("raw_size", 0) or 0))
                if sva <= va < sva + size:
                    end = sva + size
                    break
    return va, max(va, end)


def _image_range(project: Any) -> Tuple[int, int]:
    lo = hi = int(_safe_attr(project, "image_base", 0) or 0)
    for sec in list(_safe_attr(project, "sections", []) or []):
        if not isinstance(sec, dict):
            continue
        sva = int(sec.get("va", 0) or 0)
        size = max(int(sec.get("virtual_size", 0) or 0), int(sec.get("raw_size", 0) or 0))
        if size > 0:
            hi = max(hi, sva + size)
            lo = min(lo, sva) if lo else sva
    return lo, hi


def _name_evidence(name: str, scores: _Scores) -> None:
    if not name:
        return
    low = name.lower()
    if low.startswith("?") and "@@" in name:
        scores.add("c++", 1.1, f"MSVC mangled function name: {name}", compiler="msvc")
    elif re.search(r"_zn.*17h[0-9a-f]{16}e$", low):
        scores.add("rust", 1.3, f"Rust legacy mangled function name: {name}", compiler="rustc")
    elif low.startswith("_r") and len(low) > 6:
        scores.add("rust", 1.2, f"Rust v0 mangled function name: {name}", compiler="rustc")
    elif low.startswith(("_$s", "$s")):
        scores.add("swift", 1.2, f"Swift mangled function name: {name}", compiler="swiftc")
    elif "$qq" in low and "@" in name:
        scores.add("delphi", 1.3, f"Delphi mangled function name: {name}", compiler="delphi")
    elif low.startswith("_z"):
        scores.add("c++", 0.8, f"Itanium mangled function name: {name}")



def _string_evidence_at(project: Any, target: int, image_lo: int, image_hi: int, scores: _Scores) -> None:
    if not (image_lo <= target < image_hi):
        return
    try:
        raw = project.read_bytes(target, 64)
    except Exception:
        return
    low = raw.split(b"\x00", 1)[0].lower()
    if low.startswith(b".?av"):
        scores.add("c++", 1.2, "MSVC RTTI descriptor reference", compiler="msvc")
    for language, compiler, marker, weight, reason in _MARKERS:
        if marker in low:
            scores.add(language, weight, f"{reason} reference", compiler=compiler or None)
            break


def _function_scores(
    project: Any,
    fn: Any,
    global_scores: _Scores,
    iat_targets: Dict[int, str],
    image_lo: int,
    image_hi: int,
    *,
    info: Any = None,
) -> _Scores:
    scores = _Scores()
    scores.merge(global_scores)
    name = str(getattr(fn, "name", "") or "")
    _name_evidence(name, scores)

    if info is None:
        try:
            info = fn.seh()
        except Exception:
            info = None
    kind = getattr(info, "kind", None) if info is not None else None
    if kind == "cxx":
        scores.add("c++", 1.3, "MSVC C++ FuncInfo exception metadata", compiler="msvc")
    elif kind == "c_specific":
        scores.add("c", 0.45, "Win64 C scope-table exception metadata", compiler="msvc", compiler_weight=0.4)

    try:
        insns = fn.disasm(max_insns=96) or []
    except Exception:
        insns = []
    seen_refs: set[int] = set()
    for ins in insns:
        if not isinstance(ins, dict):
            continue
        for key in ("direct_target", "mem_target"):
            target = ins.get(key)
            if target is None:
                continue
            tva = int(target)
            imp_name = iat_targets.get(tva)
            if imp_name:
                _apply_import_name(imp_name, scores, f"callee {imp_name}")
                continue
            if tva not in seen_refs:
                seen_refs.add(tva)
                _string_evidence_at(project, tva, image_lo, image_hi, scores)
        for op in ins.get("operands", []) or []:
            if not isinstance(op, dict):
                continue
            imm = op.get("imm")
            if imm is None:
                continue
            tva = int(imm)
            if tva in seen_refs or tva not in iat_targets:
                continue
            seen_refs.add(tva)
            _apply_import_name(iat_targets[tva], scores, f"callee {iat_targets[tva]}")
    return scores


def detect_source_languages(project: Any, *, max_functions: Optional[int] = None) -> SourceLanguageReport:
    """Run the cheap first-pass source-language classification over every known function."""
    global_scores = _global_scores(project)
    binary = global_scores.finish()
    iat_targets = _import_target_map(project)
    image_lo, image_hi = _image_range(project)
    all_funcs = sorted(list(_safe_attr(project, "functions", []) or []), key=lambda f: int(getattr(f, "va", 0) or 0))
    funcs = all_funcs[:max_functions] if max_functions is not None else all_funcs
    regions: List[RegionLanguageGuess] = []
    for fn in funcs:
        info = None
        try:
            info = fn.seh()
        except Exception:
            info = None
        scores = _function_scores(project, fn, global_scores, iat_targets, image_lo, image_hi, info=info)
        va, end_va = _function_bounds(project, fn, info, all_funcs)
        regions.append(
            cast(RegionLanguageGuess, scores.finish(va=va, end_va=end_va, name=str(getattr(fn, "name", "") or ""), region=True))
        )
    return SourceLanguageReport(binary=binary, regions=tuple(regions))


def detect_function_language(project: Any, fn_or_va: Any) -> RegionLanguageGuess:
    """Classify one function (or VA) region using the same first-pass evidence."""
    if isinstance(fn_or_va, int):
        fn = project.func(fn_or_va)
    else:
        fn = fn_or_va
    global_scores = _global_scores(project)
    iat_targets = _import_target_map(project)
    image_lo, image_hi = _image_range(project)
    all_funcs = list(_safe_attr(project, "functions", []) or [])
    info = None
    try:
        info = fn.seh()
    except Exception:
        info = None
    scores = _function_scores(project, fn, global_scores, iat_targets, image_lo, image_hi, info=info)
    va, end_va = _function_bounds(project, fn, info, all_funcs)
    return cast(RegionLanguageGuess, scores.finish(va=va, end_va=end_va, name=str(getattr(fn, "name", "") or ""), region=True))


__all__ = [
    "RegionLanguageGuess",
    "SourceLanguageGuess",
    "SourceLanguageReport",
    "detect_function_language",
    "detect_source_languages",
]
