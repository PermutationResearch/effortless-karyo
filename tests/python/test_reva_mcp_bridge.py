"""Smoke test the stdio Karyo MCP bridge used by REVA optional MCP servers."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest


def _tiny_pe() -> bytes:
    pe = bytearray(0x1000)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    nt = 0x80
    pe[nt : nt + 4] = b"PE\x00\x00"
    coff = nt + 4
    struct.pack_into("<H", pe, coff, 0x8664)
    struct.pack_into("<H", pe, coff + 2, 1)
    struct.pack_into("<H", pe, coff + 16, 0xF0)
    struct.pack_into("<H", pe, coff + 18, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", pe, opt, 0x020B)
    struct.pack_into("<I", pe, opt + 16, 0x1000)
    struct.pack_into("<Q", pe, opt + 24, 0x140000000)
    struct.pack_into("<I", pe, opt + 32, 0x1000)
    struct.pack_into("<I", pe, opt + 36, 0x200)
    struct.pack_into("<H", pe, opt + 40, 6)
    struct.pack_into("<H", pe, opt + 48, 6)
    struct.pack_into("<I", pe, opt + 56, 0x3000)
    struct.pack_into("<I", pe, opt + 60, 0x200)
    struct.pack_into("<H", pe, opt + 68, 3)
    struct.pack_into("<I", pe, opt + 108, 16)
    sec = opt + 0xF0
    pe[sec : sec + 5] = b".text"
    struct.pack_into("<I", pe, sec + 8, 0x200)
    struct.pack_into("<I", pe, sec + 12, 0x1000)
    struct.pack_into("<I", pe, sec + 16, 0x200)
    struct.pack_into("<I", pe, sec + 20, 0x200)
    struct.pack_into("<I", pe, sec + 36, 0x60000020)
    pe[0x200 : 0x206] = b"\xb8\x2a\x00\x00\x00\xc3"  # mov eax, 0x2a; ret
    return bytes(pe)


def _spawn(tmp_path: Path):
    script = Path(__file__).resolve().parents[2] / "integrations" / "reva" / "karyo_mcp.py"
    env = dict(
        **__import__("os").environ,
        KARYO_INPUT_ROOT=str(tmp_path),
        KARYO_MCP_WORKSPACE=str(tmp_path / ".karyo-mcp"),
    )
    return subprocess.Popen(
        [sys.executable, str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env,
    )


def _call(proc, ident: int, method: str, params=None):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def test_mcp_info_lift_patch_and_replay(tmp_path):
    (tmp_path / "sample.exe").write_bytes(_tiny_pe())
    proc = _spawn(tmp_path)
    try:
        assert _call(proc, 1, "initialize")["result"]["serverInfo"]["name"] == "karyo-reva"
        tools = {t["name"] for t in _call(proc, 2, "tools/list")["result"]["tools"]}
        assert {"karyo_info", "karyo_lift", "karyo_patch", "karyo_replay"} <= tools

        info = _call(proc, 3, "tools/call", {"name": "karyo_info", "arguments": {"path": "sample.exe"}})
        assert info["result"]["isError"] is False
        assert json.loads(info["result"]["content"][0]["text"])["arch"] == "x86_64"

        lifted = _call(proc, 4, "tools/call", {
            "name": "karyo_lift", "arguments": {"path": "sample.exe", "va": "0x140001000"}
        })
        assert lifted["result"]["isError"] is False
        assert '"verified": true' in lifted["result"]["content"][0]["text"]

        patched = _call(proc, 5, "tools/call", {
            "name": "karyo_patch",
            "arguments": {"path": "sample.exe", "function_vas": ["0x140001000"], "out_path": "sample.patched.exe"},
        })
        assert patched["result"]["isError"] is False
        assert (tmp_path / "sample.patched.exe").is_file()

        replay = _call(proc, 6, "tools/call", {
            "name": "karyo_replay",
            "arguments": {"path": "sample.exe", "va": "0x140001000", "inputs": [{}]},
        })
        assert replay["result"]["isError"] is False
        assert '"passed": true' in replay["result"]["content"][0]["text"]
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
