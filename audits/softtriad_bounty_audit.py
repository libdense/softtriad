#!/usr/bin/env python3
"""
softtriad_bounty_audit.py — Local Pure-Softspace + SoftCrypt Defensive Audit Runner
Clones open-source target repositories into .gitignore'd `audit_workspaces/<name>/`
(never tracked in git), runs:
  1. Pass 1: libdense/softcrypt IMP-9 cryptographic & memory-safety static source audit
  2. Pass 2: Pure-softspace SoftFuzz N5 zero-copy snapshot fuzzing (0 B hot disk, memcmp==0)
             when a C11 harness is configured (e.g., bitcoin-core/secp256k1) + objdump
             constant-time / zero-malloc disassembly hygiene audit (SC-07)
  3. Pass 3: Captures ONLY compact structured JSON + responsible-disclosure Markdown reports
             (signed with softcrypt SHA3-512 + KMAC256-256 Da'at-v3 digest) under `audit_results/<name>/`.

Strictly defensive QA & responsible disclosure. Zero exploit synthesis. Zero external Python deps.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
WORKSPACES_DIR = os.path.join(REPO_ROOT, "audit_workspaces")
RESULTS_DIR = os.path.join(REPO_ROOT, "audit_results")
TARGETS_FILE = os.path.join(SCRIPT_DIR, "targets.json")

sys.path.insert(0, SCRIPT_DIR)
import softcrypt_audit_rules as sc_rules


def load_targets() -> dict:
    with open(TARGETS_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def sanitize_target_name(raw: str) -> str:
    base = raw.rstrip("/").split("/")[-1]
    if base.endswith(".git"):
        base = base[:-4]
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", base).strip("._-")
    return cleaned or "custom_target"


def assert_gitignored_workspace(ws_path: str) -> bool:
    """Fail closed if audit_workspaces/ is not ignored by softtriad's .gitignore."""
    rel = os.path.relpath(ws_path, REPO_ROOT)
    proc = subprocess.run(
        ["git", "-C", REPO_ROOT, "check-ignore", "-q", rel],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def clone_or_update_repo(repo_url: str, ws_path: str, clean_clone: bool = False) -> dict:
    os.makedirs(WORKSPACES_DIR, exist_ok=True)
    if not assert_gitignored_workspace(ws_path):
        raise RuntimeError(
            f"SAFETY STOP: {ws_path} is NOT ignored by .gitignore. "
            "Refusing to clone third-party source into a tracked directory."
        )
    if clean_clone and os.path.exists(ws_path):
        shutil.rmtree(ws_path)

    if not os.path.exists(os.path.join(ws_path, ".git")):
        print(f"[clone] git clone --depth 1 {repo_url} -> audit_workspaces/{os.path.basename(ws_path)}", file=sys.stderr)
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, ws_path],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed ({proc.returncode}): {proc.stderr.strip()}")
    else:
        print(f"[clone] Reusing existing local clone audit_workspaces/{os.path.basename(ws_path)}", file=sys.stderr)

    rev = subprocess.run(
        ["git", "-C", ws_path, "rev-parse", "--short=12", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    branch = subprocess.run(
        ["git", "-C", ws_path, "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return {"commit": rev or "unknown", "branch": branch or "unknown"}


def run_secp256k1_softfuzz(ws_path: str, harness_path: str, iters: int, with_asan: bool) -> dict:
    """Compile and execute the secp256k1 SoftFuzz N5 harness (0 B hot disk) + SC-07 objdump audit."""
    build_dir = os.path.join(ws_path, "_softtriad_build")
    os.makedirs(build_dir, exist_ok=True)
    secp_c = os.path.join(ws_path, "src", "secp256k1.c")
    if not os.path.exists(secp_c):
        return {"ran": False, "reason": "src/secp256k1.c not found in clone"}
    secp_srcs = [secp_c]
    for extra in ("precomputed_ecmult.c", "precomputed_ecmult_gen.c"):
        ep = os.path.join(ws_path, "src", extra)
        if os.path.exists(ep):
            secp_srcs.append(ep)

    bin_path = os.path.join(build_dir, "secp256k1_softfuzz_runner")
    cmd = [
        "gcc",
        "-O3" if not with_asan else "-O2",
        "-std=c11",
        "-DSOFTFUZZ_USER_RUNNER",
        "-DENABLE_MODULE_EXTRAKEYS=1",
        "-DENABLE_MODULE_SCHNORRSIG=1",
        f"-I{os.path.join(REPO_ROOT, 'common', 'include')}",
        f"-I{os.path.join(REPO_ROOT, 'softfuzz', 'include')}",
        f"-I{ws_path}",
        f"-I{os.path.join(ws_path, 'include')}",
        f"-I{os.path.join(ws_path, 'src')}",
        os.path.join(REPO_ROOT, "common", "src", "softtriad_core.c"),
        os.path.join(REPO_ROOT, "softfuzz", "src", "softfuzz_engine.c"),
        *secp_srcs,
        harness_path,
        "-lm",
        "-o",
        bin_path,
    ]
    if with_asan:
        cmd.insert(2, "-fsanitize=address,undefined")

    print(f"[fuzz] Building N5 SoftFuzz harness against cloned secp256k1 (asan={with_asan})...", file=sys.stderr)
    cproc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if cproc.returncode != 0:
        return {"ran": False, "reason": "compile_failed", "stderr": cproc.stderr[-1200:]}

    # Pass 2A: softcrypt SC-07 disassembly hygiene audit on the freshly built binary
    hygiene = sc_rules.audit_binary_crypto_hygiene(bin_path, symbol_prefixes=("secp256k1_",))

    # Pass 2B: Pure-softspace N5 zero-copy snapshot fuzzing (0 B hot disk)
    print(f"[fuzz] Executing N5 zero-copy snapshot fuzzing ({iters} iterations, 0 B hot disk)...", file=sys.stderr)
    rproc = subprocess.run(
        [bin_path, "--iters", str(iters), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    fuzz_json = {}
    for line in rproc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                fuzz_json = json.loads(line)
                break
            except json.JSONDecodeError:
                pass
    if not fuzz_json and rproc.stdout.strip().startswith("{"):
        try:
            fuzz_json = json.loads(rproc.stdout)
        except json.JSONDecodeError:
            fuzz_json = {"raw_stdout": rproc.stdout[-800:]}

    return {
        "ran": True,
        "exit_code": rproc.returncode,
        "asan_ubsan": with_asan,
        "iters_requested": iters,
        "fuzz_metrics": fuzz_json,
        "disassembly_hygiene": hygiene,
    }


def run_softcrypt_self_audit(ws_path: str) -> dict:
    """Calibration pass: build & verify libdense/softcrypt using its own 0 B hot-disk verifier."""
    mk = os.path.join(ws_path, "Makefile")
    if not os.path.exists(mk):
        return {"ran": False, "reason": "Makefile_not_found"}
    print("[calibrate] Running libdense/softcrypt make verify (0 B hot disk)...", file=sys.stderr)
    proc = subprocess.run(["make", "-C", ws_path, "verify"], capture_output=True, text=True, check=False)
    hygiene = sc_rules.audit_binary_crypto_hygiene(
        os.path.join(ws_path, "bin", "softcrypt_audit"),
        symbol_prefixes=("softcrypt_",),
    )
    return {
        "ran": True,
        "exit_code": proc.returncode,
        "verifier_line": next((ln for ln in proc.stdout.splitlines() if "SOFTCRYPT_VERIFIER" in ln), ""),
        "disassembly_hygiene": hygiene,
    }


def write_disclosure_markdown(out_md: str, report: dict) -> None:
    tgt = report["target"]
    st = report["static_audit"]
    fz = report["dynamic_audit"]
    rc = report["receipt_signature"]

    lines = [
        f"# Defensive Pure-`softspace` Audit Summary: `{tgt['name']}`",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Repository:** {tgt['repo_url']} (`{tgt['commit']}` on `{tgt['branch']}`)",
        f"- **Security / Disclosure Policy:** {tgt['disclosure_url']}",
        f"- **Workspace Isolation:** Cloned locally into `.gitignore`'d `audit_workspaces/{tgt['name']}` (third-party source NOT committed to `softtriad`)",
        f"- **Receipt Digest (`{rc['scheme']}`):** `SHA3-512={rc['sha3_512'][:32]}...` · `KMAC256-256={rc['kmac256_256'][:32]}...`",
        "",
        "---",
        "",
        "## 1. `softcrypt` (`IMP-9`) Cryptographic & Memory-Safety Source Audit",
        "",
        f"- **Source files scanned:** `{st['files_scanned']}` (`{st['crypto_files_scanned']}` crypto-path files)",
        f"- **Production-path candidates flagged:** `{st['prod_findings_total']}` (`test/bench` hits suppressed: `{st['test_findings_suppressed']}`)",
        "",
        "| Rule | Meaning | Prod Hits |",
        "| :--- | :--- | :---: |",
        f"| `SC-01` | Plain `memset(0)` on potential secret buffer (dead-store risk) | `{st['counts_by_rule'].get('SC-01', 0)}` |",
        f"| `SC-02` | Non-constant-time `memcmp`/`bcmp` on tag/MAC/sig/key | `{st['counts_by_rule'].get('SC-02', 0)}` |",
        f"| `SC-03` | Weak libc PRNG (`rand`/`random`) in crypto module | `{st['counts_by_rule'].get('SC-03', 0)}` |",
        f"| `SC-04` | Static/fixed nonce or IV pattern (`N2` reuse risk) | `{st['counts_by_rule'].get('SC-04', 0)}` |",
        f"| `SC-05` | Unbounded C string API (`strcpy`/`strcat`/`sprintf`/`gets`) | `{st['counts_by_rule'].get('SC-05', 0)}` |",
        f"| `SC-06` | Unchecked `realloc` self-assignment leak | `{st['counts_by_rule'].get('SC-06', 0)}` |",
        "",
    ]

    if st["findings"]:
        lines.append("### Top Candidate Findings for Manual Triage Before Reporting")
        lines.append("")
        lines.append("> **Responsible-Disclosure Rule:** Manually verify each candidate in context before contacting maintainers; confirm exploitability/impact is real and never submit unverified automated scanner output.")
        lines.append("")
        for idx, item in enumerate(st["findings"][:25], start=1):
            lines.append(
                f"{idx}. **`[{item['severity']}] {item['rule_id']}`** `{item['file']}:{item['line']}` — {item['title']}\n"
                f"   - Code: `{item['snippet']}`\n"
                f"   - Defensive fix: {item['remediation']}"
            )
        lines.append("")
    else:
        lines.append("_Zero production-path `SC-01..SC-06` static candidates flagged._")
        lines.append("")

    lines.append("## 2. Pure-`softspace` Dynamic Audit (`SoftFuzz` `N5` / `SC-07` Disassembly Hygiene)")
    lines.append("")
    if fz.get("ran"):
        lines.append(f"- **Executed:** `true` (exit code `{fz.get('exit_code')}`)")
        fm = fz.get("fuzz_metrics", {})
        if fm:
            hot_disk = fm.get("hot_disk_delta_bytes", fm.get("hot_disk_bytes_delta", "n/a"))
            resets = fm.get("total_resets", fz.get("iters_requested"))
            rate = fm.get("resets_per_sec_total", 0.0)
            faults = fm.get("findings_count", fm.get("faults_found", 0))
            mc_fail = fm.get("memcmp_failures", "n/a")
            lines.append(
                f"- **`SoftFuzz` `N5` Metrics:** resets=`{resets}` (`{rate:.1f}` resets/s), "
                f"findings=`{faults}`, hot_disk=`{hot_disk} B`, unfold_memcmp_failures=`{mc_fail}`"
            )
            h88 = fm.get("first_handle_88b_hex") or fm.get("handle_88b_hex") or ""
            if h88:
                lines.append(f"- **Deterministic `88 B` `HWM1-SL2` Replay Handle:** `{h88}`")
                lines.append(f"  - Replay command: `./bin/softtriad replay {h88}`")
        if fz.get("verifier_line"):
            lines.append(f"- **Calibration Verifier:** `{fz['verifier_line']}`")
        hyg = fz.get("disassembly_hygiene", {})
        if hyg.get("ran"):
            lines.append(
                f"- **`SC-07` Disassembly Hygiene (`{hyg['binary']}`):** "
                f"symbols_checked=`{hyg['crypto_symbols_checked']}`, "
                f"zeroize_present=`{hyg['has_zeroize_symbol']}`, "
                f"heap_alloc_in_crypto=`{len(hyg['heap_alloc_in_crypto'])}`, "
                f"var_time_div_in_crypto=`{len(hyg['var_time_div_in_crypto'])}`, "
                f"clean=`{hyg['clean']}`"
            )
    else:
        lines.append(f"- **Dynamic harness:** skipped (`{fz.get('reason', 'no_harness_configured')}`)")

    lines.append("")
    with open(out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser(description="Pure-Softspace + SoftCrypt local open-source audit runner")
    ap.add_argument("target", nargs="?", help="Target name from audits/targets.json OR public https://*.git URL")
    ap.add_argument("--list", action="store_true", help="List curated responsible-disclosure targets")
    ap.add_argument("--fuzz-iters", type=int, default=10000, help="SoftFuzz N5 iterations (default: 10000)")
    ap.add_argument("--asan", action="store_true", help="Compile SoftFuzz harness with ASan+UBSan")
    ap.add_argument("--no-fuzz", action="store_true", help="Skip dynamic harness build/execution")
    ap.add_argument("--clean-clone", action="store_true", help="Re-clone fresh into audit_workspaces/<name>")
    args = ap.parse_args()

    reg = load_targets()
    targets = reg["targets"]

    if args.list or not args.target:
        print("Curated Open-Source Audit Targets (cloned into .gitignore'd audit_workspaces/):")
        for k, v in targets.items():
            h = v.get("harness") or "static + softcrypt rules"
            print(f"  - {k:12s} [{v['language']:4s}] {v['repo_url']}  ({h})")
        print("\nOr pass any public GitHub URL directly: ./audits/run_audit.sh https://github.com/org/repo.git")
        return 0

    if args.target in targets:
        meta = targets[args.target]
        tname = args.target
        repo_url = meta["repo_url"]
        disclosure_url = meta["disclosure_url"]
        harness_rel = meta.get("harness")
    elif args.target.startswith(("https://", "http://", "git@")) or os.path.isdir(args.target):
        tname = sanitize_target_name(args.target)
        repo_url = args.target
        disclosure_url = "Check target repository SECURITY.md before reporting"
        harness_rel = None
    else:
        print(f"[ERROR] Unknown target '{args.target}'. Run --list or pass a git URL.", file=sys.stderr)
        return 2

    ws_path = os.path.join(WORKSPACES_DIR, tname)
    git_info = clone_or_update_repo(repo_url, ws_path, clean_clone=args.clean_clone)

    print(f"[static] Running softcrypt IMP-9 + memory-safety source audit on {tname}...", file=sys.stderr)
    static_res = sc_rules.scan_repository_source(ws_path)

    dyn_res = {"ran": False, "reason": "disabled_by_flag" if args.no_fuzz else "no_harness_configured"}
    if not args.no_fuzz:
        if tname == "secp256k1" and harness_rel:
            dyn_res = run_secp256k1_softfuzz(
                ws_path,
                os.path.join(REPO_ROOT, harness_rel),
                iters=args.fuzz_iters,
                with_asan=args.asan,
            )
        elif tname == "softcrypt":
            dyn_res = run_softcrypt_self_audit(ws_path)

    out_dir = os.path.join(RESULTS_DIR, tname)
    os.makedirs(out_dir, exist_ok=True)

    body = {
        "schema": "softtriad-audit-report-v1",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": {
            "name": tname,
            "repo_url": repo_url,
            "commit": git_info["commit"],
            "branch": git_info["branch"],
            "disclosure_url": disclosure_url,
        },
        "workspace_gitignored": True,
        "static_audit": static_res,
        "dynamic_audit": dyn_res,
    }
    canon = json.dumps(body, sort_keys=True).encode("utf-8")
    body["receipt_signature"] = sc_rules.sign_audit_receipt(canon)

    json_out = os.path.join(out_dir, "audit_report.json")
    md_out = os.path.join(out_dir, "DISCLOSURE_DRAFT.md")
    with open(json_out, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=2)
        fh.write("\n")
    write_disclosure_markdown(md_out, body)

    print(
        f"SOFTTRIAD_AUDIT_DONE target={tname} commit={git_info['commit']} "
        f"files={static_res['files_scanned']} prod_candidates={static_res['prod_findings_total']} "
        f"dynamic_ran={dyn_res.get('ran', False)} "
        f"report=audit_results/{tname}/audit_report.json"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
