# REVA ↔ Karyo bridge

This directory exposes Karyo's Python API as a small stdio MCP server for
[REVA](https://github.com/EynaExp/reva)'s optional MCP registry.

## Build the image

From the Karyo repository root:

```sh
docker build -t karyo:latest .
```

## Enable in REVA

1. Open **REVA → Admin panel → MCP servers**.
2. Use **Quick add → Karyo (Windows PE lifter)** (or enter the values manually):

```text
Image:   karyo:latest
Command: python3 /opt/karyo/integrations/reva/karyo_mcp.py
Memory:  2g
Network: off
```

3. Enable it, then start a new session (REVA attaches optional MCP servers when
   the session sandbox starts).

REVA mounts the session input volume at `/workspace/input`. Pass relative paths
there, or absolute `/workspace/input/...` paths. Patch/cleanup outputs are written
inside that volume so they remain visible to the session.

## Tools

| Tool | Purpose |
|---|---|
| `karyo_info` | PE architecture, image base, sections, imports/exports, function count |
| `karyo_functions` | List/filter discovered functions |
| `karyo_lift` | Lift one function to verified LLVM IR (`unmutate: true` runs deobfuscation passes) |
| `karyo_seh` | Read Win64 UNWIND_INFO, C scope tables and MSVC C++ FuncInfo |
| `karyo_patch` | Lift + compile + PE patch one or more functions; optional `erase_sections` cleanup |
| `karyo_clean_pe` | Erase dead sections, compact raw data, prune `.pdata`/relocs, fix checksum |
| `karyo_replay` | Lift the union of concrete traces for inputs, rebuild and re-emulate for equivalence/edge coverage |

The bridge only uses Python's standard library and Karyo itself; it has no model
credentials and no network requirement.
