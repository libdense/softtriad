#!/usr/bin/env python3
"""
softtriad_mcp.py - Wave Z1 Zero-Dependency JSON-RPC 2.0 MCP Server for softtriad v6.0

Wraps the persistent C11 `bin/softtriad_v6 --daemon` silicon co-processor so AI agents
and IDEs can invoke 1,000,000-loop silicon audits, zero-compiler DSO superopt funnels,
64-lane SWAR + t<0 crash cracking, direct ELF64 binary IR + CT taint audits, and
incremental 256-module repo re-audits at $0 cloud tokens and zero cold-start overhead.

Zero external Python packages; runs cleanly under `python3 -B -O` (0 assert statements).
"""
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DAEMON_BIN = ROOT / "bin" / "softtriad_v6"
V7_BIN = ROOT / "bin" / "softtriad_v7"

TOOLS = [
    {
        "name": "softtriad_audit10k",
        "description": "Run 1,000,000 authenticated HWM1 + N3a + Plato U58 RV32 silicon audit loops (~15 ms, $0 tokens).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_dso_funnel",
        "description": "Screen 50,000 superoptimization candidates in zero-compiler RV32I + EqSat-IPR + L1d Zen-3/ARM64 uOp model.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_fuzz_swar_t0",
        "description": "Run 32M-eval 64-lane S15 SWAR broadword fuzzing + t<0 Shadow-Inverse v3 64-bit guard cracking.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_decomp_ct_ir",
        "description": "Decode ELF64 binary into 16 B IR slab (0 fprintf), run Live-Flag DCE, in-memory equiv, and binary-level N3a CT audit.",
        "inputSchema": {
            "type": "object",
            "properties": {"elf_path": {"type": "string", "description": "Optional path to ELF64 .o binary"}},
        },
    },
    {
        "name": "softtriad_repo_audit",
        "description": "Run incremental 256-module repo slab re-audit (Sheaf-IPR O(deg) dirty-cone + L1 20 B seal).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_jit_dso",
        "description": "Compile and RDTSC-benchmark 1,024 superopt candidates via C5 T4 W^X native x86-64 micro-JIT (0 gcc, 0 disk).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_bisect_time",
        "description": "Query persistent incremental .gitw.hwm1 git time-travel vault (--blame-first regression/CT-leak bisection).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_clones",
        "description": "Run zero-LUT binary Golay [24,12,8] structural function-clone recognition & Sheaf-IPR superopt transfer.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "softtriad_scan_elf_rib",
        "description": "Run 128 B/iter AVX2 Teddy ELF scan + 50,000-pattern .rib.hwm1 vault + zero-zlib .sshp fuzz corpus search.",
        "inputSchema": {
            "type": "object",
            "properties": {"elf_path": {"type": "string", "description": "Optional path to ELF64 binary"}},
        },
    },
    {
        "name": "softtriad_cluster_fanout",
        "description": "Run disjoint libsoftdeck multi-node cluster sharding across heterogeneous x86_64/ARM64 nodes.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _run_v7_mode(mode: str, elf_path: str = "") -> dict:
    cmd = [str(V7_BIN), "--mode", mode]
    if elf_path:
        cmd.extend(["--elf", elf_path])
    p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if p.returncode != 0:
        return {"status": "FAIL", "stderr": p.stderr.strip()}
    return json.loads(p.stdout)


class PersistentDaemonClient:
    def __init__(self, bin_path: Path) -> None:
        self.bin_path = bin_path
        self.proc: subprocess.Popen[str] | None = None

    def _ensure(self) -> subprocess.Popen[str]:
        if self.proc is None or self.proc.poll() is not None:
            self.proc = subprocess.Popen(
                [str(self.bin_path), "--daemon"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        return self.proc

    def query(self, cmd: str) -> dict:
        p = self._ensure()
        if p.stdin is None or p.stdout is None:
            return {"status": "ERR", "reason": "pipe_unavailable"}
        p.stdin.write(cmd + "\n")
        p.stdin.flush()
        line = p.stdout.readline()
        if not line:
            return {"status": "ERR", "reason": "daemon_eof"}
        return json.loads(line)

    def close(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                if self.proc.stdin is not None:
                    self.proc.stdin.write("QUIT\n")
                    self.proc.stdin.flush()
                self.proc.wait(timeout=2.0)
            except Exception:
                self.proc.kill()
        self.proc = None


def handle_rpc(req: dict, client: PersistentDaemonClient) -> dict:
    rid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "softtriad-v7-mcp", "version": "7.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name == "softtriad_audit10k":
            res = client.query("AUDIT10K")
        elif name == "softtriad_dso_funnel":
            res = client.query("DSO_FUNNEL")
        elif name == "softtriad_fuzz_swar_t0":
            res = client.query("SWAR_FUZZ")
        elif name == "softtriad_decomp_ct_ir":
            ep = str(args.get("elf_path", "")).strip()
            res = client.query(f"BINARY_IR {ep}" if ep else "BINARY_IR")
        elif name == "softtriad_repo_audit":
            res = client.query("REPO_AUDIT")
        elif name == "softtriad_jit_dso":
            res = _run_v7_mode("wx-jit")
        elif name == "softtriad_bisect_time":
            res = _run_v7_mode("bisect-time")
        elif name == "softtriad_clones":
            res = _run_v7_mode("clones")
        elif name == "softtriad_scan_elf_rib":
            ep = str(args.get("elf_path", "")).strip()
            res = _run_v7_mode("scan-corpus", ep)
        elif name == "softtriad_cluster_fanout":
            res = _run_v7_mode("cluster")
        else:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"content": [{"type": "text", "text": json.dumps(res)}], "structuredContent": res},
        }
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def run_selftest() -> int:
    if not DAEMON_BIN.exists():
        print(json.dumps({"status": "FAIL", "reason": "bin/softtriad_v6 missing"}))
        return 1
    client = PersistentDaemonClient(DAEMON_BIN)
    try:
        ping = client.query("PING")
        r_init = handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, client)
        r_list = handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, client)
        r_a10k = handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "softtriad_audit10k", "arguments": {}}}, client)
        r_dso  = handle_rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "softtriad_dso_funnel", "arguments": {}}}, client)
        r_swar = handle_rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "softtriad_fuzz_swar_t0", "arguments": {}}}, client)
        r_bin  = handle_rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "softtriad_decomp_ct_ir", "arguments": {"elf_path": "build/x86_64_o0_seeds.o"}}}, client)
        r_repo = handle_rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "softtriad_repo_audit", "arguments": {}}}, client)
        r_jit  = handle_rpc({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "softtriad_jit_dso", "arguments": {}}}, client)
        r_git  = handle_rpc({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "softtriad_bisect_time", "arguments": {}}}, client)
        r_cln  = handle_rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "softtriad_clones", "arguments": {}}}, client)
        r_scn  = handle_rpc({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "softtriad_scan_elf_rib", "arguments": {"elf_path": "build/x86_64_o0_seeds.o"}}}, client)
        r_clu  = handle_rpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "softtriad_cluster_fanout", "arguments": {}}}, client)

        ok = (
            ping.get("status") == "PONG"
            and r_init.get("result", {}).get("serverInfo", {}).get("name") == "softtriad-v7-mcp"
            and len(r_list.get("result", {}).get("tools", [])) == 10
            and all(
                r.get("result", {}).get("structuredContent", {}).get("status") == "PASS"
                for r in (r_a10k, r_dso, r_swar, r_bin, r_repo, r_jit, r_git, r_cln, r_scn, r_clu)
            )
        )
        summary = {
            "component": "softtriad-v7-mcp",
            "status": "PASS" if ok else "FAIL",
            "tools_count": len(TOOLS),
            "audit10k": r_a10k["result"]["structuredContent"],
            "dso_funnel": r_dso["result"]["structuredContent"],
            "swar_fuzz": r_swar["result"]["structuredContent"],
            "decomp_ct_ir": r_bin["result"]["structuredContent"],
            "repo_audit": r_repo["result"]["structuredContent"],
            "jit_dso": r_jit["result"]["structuredContent"],
            "bisect_time": r_git["result"]["structuredContent"],
            "clones": r_cln["result"]["structuredContent"],
            "scan_elf_rib": r_scn["result"]["structuredContent"],
            "cluster_fanout": r_clu["result"]["structuredContent"],
        }
        print(json.dumps(summary, indent=2))
        return 0 if ok else 1
    finally:
        client.close()


def main() -> int:
    if "--selftest" in sys.argv:
        return run_selftest()
    client = PersistentDaemonClient(DAEMON_BIN)
    try:
        for line in sys.stdin:
            s = line.strip()
            if not s:
                continue
            try:
                req = json.loads(s)
            except json.JSONDecodeError:
                continue
            resp = handle_rpc(req, client)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
