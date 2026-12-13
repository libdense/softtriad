#!/usr/bin/env bash
# run_audit.sh — Local Pure-Softspace + SoftCrypt Defensive Audit Launcher
#
# Clones open-source target repositories into .gitignore'd `audit_workspaces/`
# (never tracked by git) and saves ONLY compact JSON/Markdown audit reports
# under `audit_results/<target>/`.
#
# Examples:
#   ./audits/run_audit.sh --list
#   ./audits/run_audit.sh secp256k1 --fuzz-iters 10000
#   ./audits/run_audit.sh secp256k1 --fuzz-iters 20000 --asan
#   ./audits/run_audit.sh softcrypt
#   ./audits/run_audit.sh https://github.com/ElementsProject/lightning.git
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -O -B "$SCRIPT_DIR/softtriad_bounty_audit.py" "$@"
