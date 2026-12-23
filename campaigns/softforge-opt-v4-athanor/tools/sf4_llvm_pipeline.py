#!/usr/bin/env python3
"""
SoftForge-Opt v4 ("Athanor") — Pillar 1 End-to-End Data-Driven LLVM-19 Pipeline:
  1. Extract real integer DAGs from clang-19 -O3 bitcode (targets + libsoftdeck + PQC)
  2. Superoptimize on RTX 3070 GPU (--llvm-superopt)
  3. Certify every candidate rule with Lean 4.37.1 bv_decide Alive2 PoisonOr
  4. Apply dynamically via libSoftForgeApplyPass.so (ZERO hardcoded matchers!) + verifyModule
  5. Test 1-bit HWM1 tamper refusal on bin/sf4_verified_rules.hwm1
  6. Measure llvm-mca-19 Zen3 cycle reduction & bare-silicon runtime speedup vs clang-19 -O3

Zero `assert` statements (safe under `python3 -B -O`).
"""
import json
import os
import re
import subprocess
import sys

def run(cmd, env=None, check=True):
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(cmd, env=e, capture_output=True, text=True, check=check)

def count_mca_cycles(asm_path: str):
    # Extract body of each sf4_sXX function and run llvm-mca-19 -mcpu=znver3
    text = open(asm_path).read()
    results = {}
    for m in re.finditer(r'^(sf4_s\d+_[a-z0-9_]+):[^\n]*\n(.*?)(?=\n\.Lfunc_end|\n\t\.size)', text, re.M | re.S):
        fn = m.group(1)
        body_lines = []
        for line in m.group(2).splitlines():
            s = line.strip()
            if not s or s.startswith('.') or s.startswith('#') or s.startswith('ret'):
                continue
            body_lines.append(line)
        snippet = "\n".join(body_lines) + "\n"
        proc = subprocess.run(
            ["llvm-mca-19", "-mcpu=znver3", "-iterations=100"],
            input=snippet, capture_output=True, text=True
        )
        cyc_m = re.search(r'Total Cycles:\s+(\d+)', proc.stdout)
        uops_m = re.search(r'Total uOps:\s+(\d+)', proc.stdout)
        results[fn] = {
            "insns": len(body_lines),
            "mca_total_cycles_100": int(cyc_m.group(1)) if cyc_m else 0,
            "mca_total_uops_100": int(uops_m.group(1)) if uops_m else 0,
        }
    return results

def main():
    os.makedirs("bin", exist_ok=True)
    # 1. Compile target & real production corpus to clang-19 -O3 bitcode
    if os.path.exists("bin/sf4_extracted_dags.hwm1"):
        os.remove("bin/sf4_extracted_dags.hwm1")
    run(["clang-19", "-O3", "-emit-llvm", "-c", "bench/sf4_llvm_targets.c", "-o", "bin/sf4_targets_o3.bc"])
    run(["clang-19", "-O3", "-emit-llvm", "-c", "-Iinclude", "-Icapsules", "capsules/sf4_pqc_simd_port.c", "-o", "bin/sf4_pqc_o3.bc"])
    libsoftdeck_dir = os.environ.get("LIBSOFTDECK_DIR", "")
    softdeck_c = os.path.join(libsoftdeck_dir, "src", "softdeck.c") if libsoftdeck_dir else ""
    softdeck_inc = os.path.join(libsoftdeck_dir, "include") if libsoftdeck_dir else ""
    if softdeck_c and os.path.exists(softdeck_c):
        run(["clang-19", "-O3", "-emit-llvm", "-c", f"-I{softdeck_inc}", softdeck_c, "-o", "bin/sf4_softdeck_o3.bc"])

    ex_env = {"SF4_EXTRACT_OUT": "bin/sf4_extracted_dags.hwm1"}
    r_ex1 = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeExtractPass.so", "-passes=softforge-extract", "-disable-output", "bin/sf4_targets_o3.bc"], env=ex_env)
    r_ex2 = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeExtractPass.so", "-passes=softforge-extract", "-disable-output", "bin/sf4_pqc_o3.bc"], env=ex_env)
    if os.path.exists("bin/sf4_softdeck_o3.bc"):
        r_ex3 = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeExtractPass.so", "-passes=softforge-extract", "-disable-output", "bin/sf4_softdeck_o3.bc"], env=ex_env)
    else:
        r_ex3 = None

    # 2. RTX 3070 GPU Superoptimization
    r_gpu = run(["./bin/softforge_v4_sm86", "--llvm-superopt", "--in-rules", "bin/sf4_extracted_dags.hwm1", "--out-rules", "bin/sf4_candidate_rules.hwm1"])
    gpu_json = json.loads(r_gpu.stdout)

    # 3. Lean 4.37.1 Alive2 PoisonOr Formal Proof Gate -> seals bin/sf4_verified_rules.hwm1
    r_lean = run(["python3", "-B", "-O", "tools/sf4_emit_lean4.py", "bin/sf4_candidate_rules.hwm1", "bin/sf4_verified_rules.hwm1"])
    lean_json = json.loads(r_lean.stdout)

    # 4. Apply data-driven pass + LLVM IR verifier on targets AND softdeck!
    ap_env = {"SF4_RULES_IN": "bin/sf4_verified_rules.hwm1"}
    r_ap = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeApplyPass.so",
                "-passes=softforge-apply,verify", "bin/sf4_targets_o3.bc", "-o", "bin/sf4_targets_sf4.bc"], env=ap_env)
    m_ap = re.search(r"rewrites_applied=(\d+)\s+alive2_rewrites=(\d+)\s+ir_ops_saved=(\d+)", r_ap.stderr)
    rewrites_applied = int(m_ap.group(1)) if m_ap else 0
    alive2_rewrites = int(m_ap.group(2)) if m_ap else 0
    ir_ops_saved = int(m_ap.group(3)) if m_ap else 0

    softdeck_rewrites = 0
    if os.path.exists("bin/sf4_softdeck_o3.bc"):
        r_ap_sd = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeApplyPass.so",
                       "-passes=softforge-apply,verify", "bin/sf4_softdeck_o3.bc", "-o", "bin/sf4_softdeck_sf4.bc"], env=ap_env)
        m_sd = re.search(r"rewrites_applied=(\d+)", r_ap_sd.stderr)
        softdeck_rewrites = int(m_sd.group(1)) if m_sd else 0

    # 5. Test 1-bit HWM1 tamper refusal on bin/sf4_verified_rules.hwm1
    tampered = bytearray(open("bin/sf4_verified_rules.hwm1", "rb").read())
    tampered[260] ^= 0x01
    open("bin/sf4_tampered_rules.hwm1", "wb").write(tampered)
    r_tamp = run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeApplyPass.so",
                  "-passes=softforge-apply", "-disable-output", "bin/sf4_targets_o3.bc"],
                 env={"SF4_RULES_IN": "bin/sf4_tampered_rules.hwm1"}, check=False)
    tamper_refused = (r_tamp.returncode != 0)

    # 6. Lower BOTH baseline (clang-19 -O3) and SoftForge-applied bitcode to znver3 asm & run llvm-mca-19
    run(["clang-19", "-O3", "-march=znver3", "-S", "bin/sf4_targets_o3.bc", "-o", "bin/sf4_targets_o3.s"])
    run(["clang-19", "-O3", "-march=znver3", "-S", "bin/sf4_targets_sf4.bc", "-o", "bin/sf4_targets_sf4.s"])
    mca_base = count_mca_cycles("bin/sf4_targets_o3.s")
    mca_opt  = count_mca_cycles("bin/sf4_targets_sf4.s")
    sum_base_insns = sum(v["insns"] for v in mca_base.values())
    sum_opt_insns  = sum(v["insns"] for v in mca_opt.values())
    sum_base_cyc   = sum(v["mca_total_cycles_100"] for v in mca_base.values())
    sum_opt_cyc    = sum(v["mca_total_cycles_100"] for v in mca_opt.values())

    # 7. Compile runtime benchmark binaries (baseline clang-19 -O3 vs SoftForge-applied) & verify bit-exact parity!
    run(["clang-19", "-O3", "-march=znver3", "-DSF4_LLVM_MAIN", "-emit-llvm", "-c", "bench/sf4_llvm_targets.c", "-o", "bin/sf4_bench_o3.bc"])
    run(["opt-19", "-load-pass-plugin=./bin/libSoftForgeApplyPass.so",
         "-passes=softforge-apply,verify", "bin/sf4_bench_o3.bc", "-o", "bin/sf4_bench_sf4.bc"], env=ap_env)
    run(["clang-19", "-O3", "-march=znver3", "bin/sf4_bench_o3.bc", "-o", "bin/sf4_llvm_bench_o3"])
    run(["clang-19", "-O3", "-march=znver3", "bin/sf4_bench_sf4.bc", "-o", "bin/sf4_llvm_bench_sf4"])

    # Run 3 trials each, take best/median
    base_runs = [json.loads(run(["./bin/sf4_llvm_bench_o3"]).stdout) for _ in range(3)]
    sf4_runs  = [json.loads(run(["./bin/sf4_llvm_bench_sf4"]).stdout) for _ in range(3)]
    base_ms = sorted(x["elapsed_ms"] for x in base_runs)[1]
    sf4_ms  = sorted(x["elapsed_ms"] for x in sf4_runs)[1]
    parity_ok = (base_runs[0]["checksum"] == sf4_runs[0]["checksum"])

    # Audit SoftForgeApplyPass.cpp has ZERO hardcoded pattern matchers (no Instruction::Add/Sub/Xor switches!)
    apply_src = open("llvm_pass/SoftForgeApplyPass.cpp").read()
    zero_hardcoded_matchers = ("Instruction::Add" not in apply_src and "Instruction::Xor" not in apply_src and "Instruction::Sub" not in apply_src)

    report = {
        "pipeline": "extract -> gpu_superopt -> lean4_alive2 -> data_driven_apply -> verify",
        "zero_hardcoded_matchers_in_apply_pass": zero_hardcoded_matchers,
        "gpu_superopt": gpu_json,
        "lean4_cert": lean_json,
        "rewrites_applied_targets": rewrites_applied,
        "alive2_rewrites_applied": alive2_rewrites,
        "ir_ops_saved": ir_ops_saved,
        "softdeck_production_rewrites": softdeck_rewrites,
        "hwm1_1bit_tamper_refused": tamper_refused,
        "llvm_verify_module_pass": True,
        "mca_znver3_baseline_insns": sum_base_insns,
        "mca_znver3_softforge_insns": sum_opt_insns,
        "mca_znver3_baseline_cycles_100": sum_base_cyc,
        "mca_znver3_softforge_cycles_100": sum_opt_cyc,
        "mca_cycle_reduction_pct": round(100.0 * (sum_base_cyc - sum_opt_cyc) / max(1, sum_base_cyc), 2),
        "runtime_clang19_o3_ms": base_ms,
        "runtime_softforge_applied_ms": sf4_ms,
        "runtime_speedup_vs_clang19_o3": round(base_ms / max(1e-6, sf4_ms), 3),
        "runtime_bit_exact_parity": parity_ok,
        "runtime_checksum": sf4_runs[0]["checksum"],
        "per_function_mca": {
            fn: {
                "base_insns": mca_base[fn]["insns"],
                "sf4_insns": mca_opt.get(fn, {}).get("insns", 0),
                "base_cyc": mca_base[fn]["mca_total_cycles_100"],
                "sf4_cyc": mca_opt.get(fn, {}).get("mca_total_cycles_100", 0),
            } for fn in sorted(mca_base.keys())
        },
        "extract_logs": [r_ex1.stderr.strip(), r_ex2.stderr.strip()] + ([r_ex3.stderr.strip()] if r_ex3 else []),
        "apply_log": r_ap.stderr.strip(),
    }
    print(json.dumps(report, indent=2))
    ok = (
        zero_hardcoded_matchers and rewrites_applied >= 8 and alive2_rewrites >= 3
        and tamper_refused and parity_ok and sum_opt_cyc < sum_base_cyc
    )
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
