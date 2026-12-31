<p align="center">
  <img src="docs/logo.png" alt="KARYO Logo" style="width: 300px">
  <h1 align="center">Karyo</h1>
  <p align="center"><a href="README.zh-Hans-CN.md">简体中文</a></p>
  <p align="center">Agent-first binary lifter and bin2bin devirtualization/deobfuscation framework.</p>
</p>

<p align="center">
  <a href="https://github.com/eversinc33/Karyo/actions"><img src="https://github.com/eversinc33/Karyo/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/version-0.2.2-blue" alt="Version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="Version">
  <img src="https://img.shields.io/badge/core-c++-blue" alt="C++">
  <img src="https://img.shields.io/badge/API-python-blue" alt="Python">
</p>

**Karyo** is an **Agent-First** devirtualization, deobfuscation and binary lifting framework, integrating LLVM, SLEIGH, Bitwuzla, CoBRA and Unicorn, targeting Windows x86 (32 and 64bit) PEs. Lifting puts you back on the same level that compile-time obfuscators are working on and Karyo is designed to make this as friction-less as possible.

### Features & Architecture

Karyo models deobfuscation as a programmable, iterative pipeline (**x86/x64 -> SLEIGH P-Code -> Direct-SSA LLVM 19 IR -> Windows COFF -> Patched PE**). Rather than a one-click out-of-the-box unpacker or devirtualizer, it exposes composable C++/Python primitives for writing target-specific exploration hooks, structured IR edits, custom pass pipelines, overlays, and binary patches:

- **Agent-First Python API:** Write concise, typed Python scripts directly against the in-process C++20 core (`import karyo`), paired with a ready-to-use agent playbook in [`skills/karyo/SKILL.md`](skills/karyo/SKILL.md).
- **Transactional Workspace:** Every transformation runs inside an explicit `experiment()` branch with automatic IR metrics diffs, snapshots, `commit`, and `rollback`—built for iterative, trial-and-verify agent workflows.
- **Source-Language First Pass:** `proj.detect_source_languages()` / `fn.detect_language()` returns probable per-region language and compiler hints with confidence and evidence (imports, exports, sections, strings, SEH metadata, mangled names, and disassembly references) before lifting; explicitly heuristic, not proof.
- **Pure-P-Code Concolic Explorer & Direct-SSA Lifter:** Explores obfuscated functions and VMs purely at the SLEIGH P-Code level using a hash-consed expression DAG (`ValueGraph`), copy-on-write byte-granular state (`EvalState`), finite-domain/`KnownBits` reasoning (`ValueFacts`), and staged topological diamond/loop joins—then emits clean SSA LLVM IR in a single pass with zero register-alloca bloat. Supports configurable `NodeKey`/VPC tracking, programmable call boundaries and incremental `ConcolicSession.resume()` for interactive indirect-jump resolution.
- **Layered `OverlayMap` & Fast-Path Unicorn Micro-Emulation:** Layer runtime snapshots (decrypted bytecode, unpacked `.data`, resolved handler tables) with explicit `Constant`/`Mutable`/`Volatile` memory policies on top of the PE image, driven by fast-path Unicorn breakpoints, watchpoints, TEB/PEB setup, and wildcard pattern scanning (`find_pattern`).
- **Formal (`Bitwuzla`) & Differential (`Unicorn`) Verification:** Read-only Bitwuzla SMT engine with loop-immune Cone-of-Influence slicing and per-output equivalence proofs (`smt.verify_equiv`), complemented by side-by-side relocated-PE Unicorn differential testing (`verify_by_emulation`) with auto-marshaled `InputCase` buffers, ABI checks, and replay instruction-coverage reporting (`fully_covered`, `coverage_percent`).
- **Trace Acceptance by Replay:** `karyo.replay_trace` / `karyo.replay_corpus` lift the union of concrete traces, fold untaken `unexplored` arms, re-emulate the rebuilt function on every input, and report observed CFG edge coverage (`missing_edges`, `folded_branches`).
- **ASLR-Safe bin2bin COFF Codegen & PE Patching:** Compiles simplified LLVM IR directly to Windows COFF (`.obj`) with native relocations, Win64/x86 ABI shims, non-destructive IAT extension (`add_imports` / `import_rewrites`), `.pdata`/`.reloc` updates, and in-place (`wipe_ranges`) or `.karyo`-section detour patching. `patch_binary(..., seh={orig_va: SehSpec(...)})` emits Win64 C scope-table handler metadata (`__C_specific_handler`) for rebuilt functions.
- **PE Cleanup Post-Pass:** `karyo.clean_pe(src, out, erase_sections=[".vmp"])` erases dead sections, compacts raw file data, prunes `.pdata`/base-relocation entries inside erased VA ranges, and rebuilds PE headers and checksum (fails closed when any other data directory points into an erased section).
- **Win64 Exception Handling:** `proj.seh_info(va)` reads `UNWIND_INFO`, C scope tables, MSVC C++ `FuncInfo`, and LSDA call sites; x64 `proj.emulate` dispatches CPU faults (`int3`, divide-by-zero, illegal instruction, access violations) through `.pdata` C scope tables, running `__except` filters/targets and `__finally` funclets (records exposed via `EmulationResult.exceptions`).
- **Minimal ELF first rung:** `create()` also accepts a tiny x86-64 ELF with one RWX `PT_LOAD` and no sections/relocations/dynamic linking (test-corpus seed, not general ELF support).

### Getting started

#### 1. Build the Docker image
- **REVA bridge:** `integrations/reva/karyo_mcp.py` exposes Karyo's PE lifting, SEH, patching and replay tools to [REVA](https://github.com/EynaExp/reva) as an optional stdio MCP server; build `karyo:latest` from the Dockerfile, then enable the **Karyo** preset in REVA's Admin → MCP servers.

Karyo bundles LLVM 19 (including `g++` and `llvm-19-dev` for compiling custom native LLVM pass plugins), LIEF, Zydis, Unicorn, Bitwuzla, SLEIGH, and CoBRA inside a single Docker image so there are no host dependency issues:

```bash
git clone https://github.com/eversinc33/Karyo.git
cd Karyo
docker build -t karyo .
```

#### 2. Install the agent skill

The skill contains the documentation for your agent to use **Karyo** (including how to run the container with a mounted persistent workspace). Copy [`skills/karyo/SKILL.md`](skills/karyo/SKILL.md) into your agent's skills directory.

#### 3. Use it 

Prompt your agent, e.g.:

> Load the `karyo` skill and fold the string encryption in `sample.exe`

or

> Devirtualize the anti-cheat driver `sample.sys`

### Examples

[examples](examples/) contains Karyo-script examples.

### Showcase

Devirtualized Tencent VM DriverEntry for ACE:

![](./docs/tvm.jpeg)

VMP Ultimate 3.12 switch case with globals:

![](./docs/vmp.jpeg)

VMP Un-mutation:

![](./docs/mutate.png)

### Disclaimer

**Karyo** is experimental software, and as any software, not free of bugs. Feel free to [report bugs and request features via GitHub Issues](https://github.com/eversinc33/Karyo/issues). Please include a minimal reproducer (or the sample) and have your agent generate a bug summary.

You still need ~3 braincells and some money for an AI sub for Karyo to work.

Also, run Karyo in a VM if you care about security. As a 50k LoC LLM generated project, expect memory corruption bugs which can *theoretically* execute code in the lifter.

### License and Attribution

All original material in this repository is licensed under the [MIT License](LICENSE), except for the vendored third-party modules under `third_party/`, which retain their respective licenses:

- [`third_party/sleigh/`](third_party/sleigh/) (Ghidra SLEIGH) — **Apache License 2.0** ([`LICENSE`](third_party/sleigh/LICENSE))
- [`third_party/cobra/`](third_party/cobra/) (Trail of Bits CoBRA) — **Apache License 2.0** ([`LICENSE`](third_party/cobra/LICENSE))

External system dependencies linked at build time include LLVM 19 (Apache-2.0 with LLVM Exception), LIEF (Apache-2.0), Zydis (MIT), Bitwuzla (MIT), SQLite3 (Public Domain), zstd (BSD-3-Clause), nanobind (BSD-3-Clause), and Unicorn Engine (**GPL-2.0-only**). Karyo is distributed as source code only (build locally via `Dockerfile` or CMake) rather than pre-built binaries or images.
