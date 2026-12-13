#!/bin/bash
# test_binary.sh - End-to-end SoftTriad v2.0 test harness against any Linux x86-64 ELF64 binary.
#
# Usage:
#   ./test_binary.sh [TARGET_BINARY] [OPTIONS]
#
# Options:
#   --threads N       OpenMP worker threads (default: nproc or 2)
#   --agents N        Virtual swarm agent horizon (default: 10000000)
#   --fuzz-iters N    SoftFuzz N5 reset iterations (default: 160000)
#   --out-dir DIR     Directory for emitted C11 and JSON receipts
#   --skip-dso        Skip Stage 3 dso-ss compiler selftest (faster repeat runs)
#   -h, --help        Show this help message

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET=""
THREADS="$(nproc 2>/dev/null || echo 2)"
AGENTS="10000000"
FUZZ_ITERS="160000"
OUT_DIR=""
SKIP_DSO=0

usage() {
  sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --threads)    THREADS="$2"; shift 2 ;;
    --agents)     AGENTS="$2"; shift 2 ;;
    --fuzz-iters) FUZZ_ITERS="$2"; shift 2 ;;
    --out-dir)    OUT_DIR="$2"; shift 2 ;;
    --skip-dso)   SKIP_DSO=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    -*)           echo "[ERROR] Unknown option: $1" >&2; usage; exit 2 ;;
    *)
      if [[ -z $TARGET ]]; then
        TARGET="$1"
      else
        echo "[ERROR] Unexpected extra argument: $1" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

# Auto-build SoftTriad binaries if not yet compiled
if [[ ! -x "$ROOT_DIR/bin/softdecomp_v3" ]] \
   || [[ ! -x "$ROOT_DIR/bin/softfuzz" ]] \
   || [[ ! -x "$ROOT_DIR/bin/dso_ss" ]] \
   || [[ ! -x "$ROOT_DIR/bin/softtriad_swarm" ]] \
   || [[ ! -f "$ROOT_DIR/build/x86_64_o0_seeds.o" ]]; then
  echo "[BUILD] Compiling SoftTriad v2.0 toolchain..."
  make -C "$ROOT_DIR" all
fi

if [[ -z $TARGET ]]; then
  TARGET="$ROOT_DIR/build/x86_64_o0_seeds.o"
fi

if [[ ! -f $TARGET ]]; then
  echo "[ERROR] Target binary not found: $TARGET" >&2
  exit 1
fi

TARGET_ABS="$(readlink -f "$TARGET")"
RAW_BASE="$(basename "$TARGET_ABS")"
BASE_NAME="${RAW_BASE//[^A-Za-z0-9._-]/_}"
if [[ -z $OUT_DIR ]]; then
  OUT_DIR="$ROOT_DIR/results/binary_test_${BASE_NAME}"
fi
EMIT_DIR="$OUT_DIR/emitted_c11"
OBJ_DIR="$OUT_DIR/compiled_objs"
mkdir -p "$OUT_DIR" "$EMIT_DIR" "$OBJ_DIR"

echo "========================================================================"
echo " SoftTriad v2.0 Binary Test Harness"
echo "========================================================================"
echo "  Target   : $TARGET_ABS"
echo "  Threads  : $THREADS | Agents: $AGENTS | Fuzz Iters: $FUZZ_ITERS"
echo "  Out Dir  : $OUT_DIR"

# 0. Inspect ELF64 x86-64 header (fail-closed on non-ELF64/non-x86_64)
python3 - "$TARGET_ABS" <<'PY'
import os, struct, sys
p = sys.argv[1]
sz = os.path.getsize(p)
with open(p, "rb") as f:
    data = f.read()
if len(data) < 64 or data[:4] != b"\x7fELF":
    sys.stderr.write("[ERROR] Not an ELF binary.\n")
    sys.exit(1)
ei_class = data[4]
e_type, e_machine = struct.unpack_from("<HH", data, 16)
e_shoff = struct.unpack_from("<Q", data, 40)[0]
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
if ei_class != 2 or e_machine != 62:
    sys.stderr.write(f"[ERROR] Requires ELF64 x86-64 (got class={ei_class}, machine={e_machine}).\n")
    sys.exit(1)
tmap = {1: "ET_REL (.o)", 2: "ET_EXEC", 3: "ET_DYN (PIE/.so)"}
has_symtab = False
text_sz = 0
if e_shoff and e_shstrndx < e_shnum:
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type = struct.unpack_from("<II", data, base)
        sh_size = struct.unpack_from("<Q", data, base + 32)[0]
        if sh_type == 2:
            has_symtab = True
        end = data.find(b"\x00", shstr_off + sh_name)
        name = data[shstr_off + sh_name:end].decode("latin1", errors="ignore")
        if name == ".text":
            text_sz = sh_size
sym_mode = "symtab_present" if has_symtab else "stripped_fallback"
print(f"  ELF Info : {tmap.get(e_type, str(e_type))} | size={sz} B | .text={text_sz} B | symbols={sym_mode}")
PY

echo "------------------------------------------------------------------------"
echo "[Stage 1/4] SoftDecomp-v3.1: Lifting ELF64 -> Superoptimized C11"
"$ROOT_DIR/bin/softdecomp_v3" \
  --elf "$TARGET_ABS" \
  --threads "$THREADS" \
  --emit-dir "$EMIT_DIR" > "$OUT_DIR/softdecomp.json"

python3 - "$OUT_DIR/softdecomp.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
e = d["elf_x86_64"]
m2 = d["m2_1024_funcs"]
cg = d["c11_codegen"]
print(f"  Status          : {d['status']} (0 B hot disk = {d['hot_disk_delta_bytes']} B, inv_err = {d['inv_errors']})")
print(f"  ELF64 Lifted    : {e['funcs']} funcs/blocks | {e['raw_insns']} raw -> {e['a0_insns']} A0 insns ({e['a0_contraction_x']:.3f}x)")
print(f"  M2 Lift Speed   : {m2['mb_per_s']:.2f} MB/s ({m2['m_insns_per_s']:.2f} M insns/s) | N6 dedup = {m2['n6_dedup']}")
print(f"  C11 Codegen     : {cg['mb_per_s']:.2f} MB/s ({cg['m_loc_per_s']:.2f} M LOC/s) | O(1) mount = {d['o1_virtual_mount_us']:.4f} us")
print(f"  N2/SWAR/MCT-21  : N2 {d['n2_cfg_branch_speedup_x']:.2f}x (memcmp={d['n2_unfold_memcmp']}) | SWAR {d['b1_4b_swar']['gbit_ops_s']:.2f} Gbit-ops/s | MCT-21 {d['mct21']['prune_speedup_x']:.1f}x")
assert d["status"] == "PASS" and d["hot_disk_delta_bytes"] == 0 and d["inv_errors"] == 0
PY

# Compile every emitted C11 file strictly under -O3 -std=c11 -Wall -Wextra -Werror
for cfile in "$EMIT_DIR"/*.c; do
  cname="$(basename "$cfile" .c)"
  gcc -O3 -march=native -std=c11 -Wall -Wextra -Werror -c "$cfile" -o "$OBJ_DIR/${cname}.o"
  echo "  [GCC PASS] Compiled $cname.c -> ${cname}.o (0 warnings)"
done

echo "------------------------------------------------------------------------"
echo "[Stage 2/4] SoftFuzz v2.0: N5 Snapshot Reset + 88 B HWM1-SL2 Replay & Negative Control"
"$ROOT_DIR/bin/softfuzz" \
  --target 0 \
  --iters "$FUZZ_ITERS" \
  --threads "$THREADS" > "$OUT_DIR/softfuzz.json"

HANDLE_HEX="$(python3 - "$OUT_DIR/softfuzz.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(d["first_handle_88b_hex"])
PY
)"

"$ROOT_DIR/bin/softfuzz" --target 0 --replay "$HANDLE_HEX" > "$OUT_DIR/softfuzz_replay.json"

# Flip 1 bit in the 88 B handle to verify fail-closed altered-handle negative_control
ALTERED_HEX="$(python3 - "$HANDLE_HEX" <<'PY'
import sys
b = bytearray.fromhex(sys.argv[1])
b[40] ^= 0x01
print(b.hex())
PY
)"

NEG_CTRL_STATUS="FAIL"
if ! "$ROOT_DIR/bin/softfuzz" --target 0 --replay "$ALTERED_HEX" > "$OUT_DIR/softfuzz_negctrl.json" 2>&1; then
  NEG_CTRL_STATUS="PASS (altered 88 B handle rejected: state_mismatch)"
fi

python3 - "$OUT_DIR/softfuzz.json" "$OUT_DIR/softfuzz_replay.json" "$NEG_CTRL_STATUS" <<'PY'
import json, sys
sf = json.load(open(sys.argv[1]))
rp = json.load(open(sys.argv[2]))
nc = sys.argv[3]
print(f"  Status          : {sf['status']} (0 B hot disk = {sf['hot_disk_delta_bytes']} B, memcmp_fail = {sf['memcmp_failures']})")
print(f"  N5 Throughput   : {sf['resets_per_sec_per_core']:,.1f} resets/s/core ({sf['resets_per_sec_total']:,.1f} total)")
print(f"  Findings/Shrink : {sf['findings_count']} findings | {sf['total_bits_shrunk']} delta bits shrunk | vbad_unfold = {sf['vbad_rejected_unfolded']}")
print(f"  88 B Replay     : {rp['status']} | cached = {rp['replay_cached_us']:.2f} us | cold = {rp['replay_cold_us']:.2f} us | fault = {rp['fault']} | step = {rp['step']}")
print(f"  Negative Control: {nc}")
assert sf["status"] == "PASS" and rp["status"] == "PASS" and nc.startswith("PASS")
PY

echo "------------------------------------------------------------------------"
if (( SKIP_DSO == 0 )); then
  echo "[Stage 3/4] dso-ss v2.0: Lean Superoptimizer (6 Auto-Controls + Dual K1/K2 FWER)"
  "$ROOT_DIR/bin/dso_ss" --selftest "$OUT_DIR/dso_work" > "$OUT_DIR/dso_ss.json"
  python3 - "$OUT_DIR/dso_ss.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
c = d["controls"]
k1 = d["swar_fast_candidate"]
k2 = d["crc32_buf_candidate"]
print(f"  Status          : {d['status']} | 6/6 controls = {list(c.values())} | hot_disk = {d['hot_screen_disk_delta_bytes']} B")
print(f"  K1 SWAR Popcnt  : {k1['outcome']} ({k1['equiv']}, confirm={k1['confirm_pct']:.2f}% faster, FWER={k1['fwer_confidence']:.4f})")
print(f"  K2 CRC32 Buffer : {k2['outcome']} ({k2['equiv']}, confirm={k2['confirm_pct']:.2f}% faster, FWER={k2['fwer_confidence']:.4f})")
print(f"  CX / FWER-64    : cx_ring={d['cx_ring_count']} | calib_preserved={d['calibration_preserved_on_cx']} | fwer_64={d['fwer_64_finalists']:.6f}")
print(f"  Sandbox         : {d['sandbox']}")
assert d["status"] == "PASS" and d["hot_screen_disk_delta_bytes"] == 0
assert k1["outcome"] == "qualified" and k2["outcome"] == "qualified"
PY
else
  echo "[Stage 3/4] dso-ss v2.0: Skipped (--skip-dso)"
fi

echo "------------------------------------------------------------------------"
echo "[Stage 4/4] 10M IPR Hybrid Swarm Coordinator against Target Binary"
"$ROOT_DIR/bin/softtriad_swarm" \
  --elf "$TARGET_ABS" \
  --agents "$AGENTS" \
  --threads "$THREADS" > "$OUT_DIR/swarm.json"

python3 - "$OUT_DIR/swarm.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
sd = s["softdecomp_v31"]
sf0 = s["softfuzz_target0"]
sf2 = s["softfuzz_diff_target2"]
print(f"  Status          : {s['status']} | agents = {s['addressable_cells']:,} | conservation = {s['conservation_exact']}")
print(f"  Hydrostatic IPR : epochs = {s['ipr_epochs']} | rebalanced = {s['hydrostatic_rebalanced']} | Merlin diversity = {s['merlin_diversity_pct']:.2f}%")
print(f"  Invariants      : hot_disk = {s['hot_disk_delta_bytes']} B | RCU IPC = {s['rcu_ipc_bytes']} B | PeakRSS = {s['peak_rss_ratio']:.4f} | Quartet = {s['highwayman_quartet_verified']}")
print(f"  Swarm SoftFuzz  : T0 {sf0['resets_per_sec_per_core']:,.1f}/s/core ({sf0['replay_cached_us']:.2f} us) | T2 Diff {sf2['resets_per_sec_per_core']:,.1f}/s/core ({sf2['replay_cached_us']:.2f} us)")
print(f"  Swarm SoftDecomp: {sd['elf_funcs_lifted']} funcs lifted ({sd['elf_a0_contraction_x']:.3f}x A0) | M2 {sd['m2_mb_per_s']:.1f} MB/s | Codegen {sd['c11_codegen_mb_per_s']:.1f} MB/s")
print(f"  SSZ2 Global Root: {s['ssz2_global_root']}")
assert s["status"] == "PASS" and s["conservation_exact"] == 1 and s["hot_disk_delta_bytes"] == 0
PY

echo "========================================================================"
echo " [ALL STAGES PASS] Artifacts written to: $OUT_DIR"
echo "   - Emitted C11 : $EMIT_DIR/"
echo "   - JSON Reports: $OUT_DIR/*.json"
echo "========================================================================"
