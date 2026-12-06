# R318 Card B AUDIT

Authoritative deliverables: evidence.py (collector), run_output.txt (single-run full output), evidence.json (structured), AUDIT.md (this file).
result.txt and SUMMARY_B.md in this directory are stale artifacts of an earlier partial attempt and are NOT authoritative.

Static only: no gamemd.exe launch, no dynamic sampling.
Single streaming TSV pass; capstone detail=True confined to isolated windows.

## Verdict: H2

call resolves through a thunk to global slot 0xb782c8; sole writer 0x7d06d2 stores register eax sourced from dword ptr [esp+0xc], a runtime caller argument, not an immediate code pointer; no static immediate installer exists

## Controls

- POS1 PASS
- POS2 PASS
- POS3 PASS
- NEG1 PASS
- NEG2 PASS
- NEG3 PASS

## Key numbers

- TSV rows: 1392706
- Allocator window rows: 16
- Slot refs: 4 (writes 1, reads 3)
- Raw slot-dword hits in .text: 4
- Raw hits at instruction starts: 0
- Overlaps with TSV slot references: 4
- Code-range immediates near writer: 2

Full reproducible output: run_output.txt
