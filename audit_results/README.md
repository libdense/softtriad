# `audit_results/` - Captured Pure-`softspace` + `softcrypt` Audit Receipts

This directory stores **only** compact, structured audit outputs (`audit_report.json` and `DISCLOSURE_DRAFT.md`, signed with `softcrypt` `IMP-9` `SHA3-512` + `KMAC256-256` digests and any `88 B` `HWM1-SL2` deterministic replay handles).

All cloned third-party repositories live strictly inside `.gitignore`'d `audit_workspaces/` and are never committed to `libdense/softtriad`.

## Running a Local Audit

```bash
./audits/run_audit.sh --list
./audits/run_audit.sh secp256k1 --fuzz-iters 10000
./audits/run_audit.sh softcrypt
./audits/run_audit.sh https://github.com/org/repo.git
```
