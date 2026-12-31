"""First-pass probable source-language detection."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import karyo


class _FakeFn:
    def __init__(self, va: int, name: str = "", size_hint: int = 0x20, kind=None, insns=()):
        self.va = va
        self.name = name
        self.size_hint = size_hint
        self._kind = kind
        self._insns = list(insns)

    def seh(self):
        if self._kind is None:
            return None
        return SimpleNamespace(kind=self._kind, function_end=self.va + self.size_hint)

    def disasm(self, max_insns: int = 96):
        return self._insns


class _FakeProject:
    image_base = 0x140000000

    def __init__(self, *, regions=(), imports=(), exports=(), functions=(), sections=()):
        self.regions = [(int(va), bytes(data)) for va, data in regions]
        self.imports = list(imports)
        self.exports = list(exports)
        self.functions = list(functions)
        self.sections = list(sections)
        self.pdata_entries = []

    def read_bytes(self, va: int, size: int, **kwargs):
        for base, data in self.regions:
            if base <= va < base + len(data):
                off = va - base
                chunk = data[off : off + size]
                if len(chunk) < size:
                    raise KeyError("truncated")
                return chunk
        raise KeyError(va)


def _sec(name: str, va: int, size: int = 0x400, perm: str = "r--"):
    return {"name": name, "va": va, "virtual_size": size, "raw_size": size, "perm": perm}


def test_rust_binary_and_region() -> None:
    rdata = (b"\x00" * 0x20 + b"rustc core::panicking library/std/src\0").ljust(0x400, b"\x00")
    fn = _FakeFn(0x140001000, "_ZN4core3fmt17h0123456789abcdefE")
    proj = _FakeProject(
        regions=[(0x140002000, rdata)],
        exports=[{"name": fn.name}],
        functions=[fn],
        sections=[_sec(".rdata", 0x140002000)],
    )
    report = karyo.detect_source_languages(proj)
    assert report.binary.language == "rust"
    assert report.binary.compiler == "rustc"
    assert report.binary.confidence >= 0.7
    assert report.regions and report.regions[0].language == "rust"
    assert any("rust" in e.lower() for e in report.regions[0].evidence)


def test_go_section_and_functions() -> None:
    fn = _FakeFn(0x140001000)
    proj = _FakeProject(
        functions=[fn],
        sections=[_sec(".gopclntab", 0x140002000), _sec(".text", 0x140001000, perm="r-x")],
    )
    report = karyo.detect_source_languages(proj)
    assert report.binary.language == "go"
    assert report.binary.compiler == "gc"
    assert report.by_va(0x140001010).language == "go"


def test_delphi_markers_and_layout() -> None:
    data = b"Borland Delphi System.SysUtils\0" + b"\x00" * 300
    fn = _FakeFn(0x140001000, "@System@Halt$qqrv")
    proj = _FakeProject(
        regions=[(0x140002000, data)],
        exports=[{"name": fn.name}],
        functions=[fn],
        sections=[
            _sec("CODE", 0x140001000, perm="r-x"),
            _sec("DATA", 0x140003000, perm="rw-"),
            _sec("BSS", 0x140004000, perm="rw-"),
            _sec(".rdata", 0x140002000),
        ],
    )
    report = karyo.detect_source_languages(proj)
    assert report.binary.language == "delphi"
    assert report.binary.compiler == "delphi"
    assert report.regions[0].language == "delphi"


def test_cxx_seh_name_and_import_call() -> None:
    iat = 0x140005000
    fn = _FakeFn(
        0x140001000,
        "?check@@YAXH@Z",
        kind="cxx",
        insns=[{"direct_target": None, "mem_target": iat, "operands": []}],
    )
    proj = _FakeProject(
        imports=[{"dll": "MSVCP140.dll", "name": "_CxxThrowException", "iat_va": iat}],
        functions=[fn],
        sections=[_sec(".text", 0x140001000, perm="r-x")],
    )
    guess = karyo.detect_function_language(proj, fn)
    assert guess.language == "c++"
    assert guess.compiler == "msvc"
    assert guess.evidence


def test_c_scope_table_defaults_to_c() -> None:
    fn = _FakeFn(0x140001000, kind="c_specific")
    proj = _FakeProject(
        imports=[{"dll": "ucrtbase.dll", "name": "malloc", "iat_va": 0x140005000}],
        functions=[fn],
        sections=[_sec(".text", 0x140001000, perm="r-x")],
    )
    report = karyo.detect_source_languages(proj)
    assert report.binary.language == "c"
    assert report.binary.compiler == "msvc"
    assert report.regions[0].language == "c"
    assert report.regions[0].compiler == "msvc"


def test_unknown_when_no_evidence() -> None:
    fn = _FakeFn(0x140001000)
    proj = _FakeProject(functions=[fn], sections=[_sec(".text", 0x140001000, perm="r-x")])
    report = karyo.detect_source_languages(proj)
    assert report.binary.language == "unknown"
    assert report.regions[0].language == "unknown"
    assert report.regions[0].confidence == 0.0


def test_project_and_function_methods(tmp_path: Path) -> None:
    from test_phase4_vm_devirt_e2e import build_pe64_three_sections

    exe = tmp_path / "lang.exe"
    exe.write_bytes(build_pe64_three_sections(b"\xC3", b"msvcp140.dll\0"))
    proj = karyo.create(exe, tmp_path / "ws", discover_functions=False)
    fn = proj.add_function(0x140001000, name="?check@@YAXH@Z", size_hint=1)
    report = proj.detect_source_languages()
    assert report.binary.language == "c++"
    assert report.binary.compiler == "msvc"
    guess = fn.detect_language()
    assert guess.language == "c++"
    assert guess.va == 0x140001000
    assert guess.end_va >= 0x140001001
