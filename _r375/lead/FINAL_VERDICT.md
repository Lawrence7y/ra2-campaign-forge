# R375 final verdict — lead independent recompute (85/85 PASS)

## Game-code questions
1. Do the four upstream calls to 0x7cbe1c pass a stable global flag, or caller-local/inline values?
2. Are the 52 ret-first and 4 reported mid-instruction registered entry VAs coherent callback stubs, cleanup tails, or an undecidable mixture?

## Scope and method
Two independent HY4-free executor cards were dispatched from t628 with 80-turn requests. Both were
reclaimed in-session via `re-tool wait_subagents 2229 2230`. Lead recompute
`_r375/lead/lead_recompute.py` emits `_r375/lead/lead_recompute.txt`: 85 rows, 85 PASS, 0 FAIL.
It uses detail=False and narrow windows only; no whole-text detail disassembly, no gamemd.exe
launch, no dynamic inference. SHA-256 of `ra2bench/gamemd.exe` is
`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, matching both cards.

## Card A — task 2229 — H2 confirmed: no stable global flag
- Requested 80 turns; harness reported 33 turns, elapsed 229 s, no overtime; agent reported 10 tool calls.
- Artifacts were initially written to `lead/next_re_20261117_r14/_r375/cardA/`; lead copied them
  verbatim to the required `_r375/cardA/` (`result.json`, `evidence.txt`, `SUMMARY_A.md`, `collect.py`).
- Four calls: 0x7cbde4 e833000000, 0x7cbdf5 e822000000, 0x7cbe04 e813000000, 0x7cbe13 e804000000,
  all resolving to 0x7cbe1c.
- In cdecl push order arg3/arg2/arg1, the 12 argument instructions are:
  0x7cbddc push 0, 0x7cbdde push 0, 0x7cbde0 push [esp+0xc];
  0x7cbded push 0, 0x7cbdef push 1, 0x7cbdf1 push [esp+0xc];
  0x7cbdfe push 1, 0x7cbe00 push 0, 0x7cbe02 push 0;
  0x7cbe0d push 1, 0x7cbe0f push 1, 0x7cbe11 push 0.
- Shared data-absolute-address count across the four call windows is 0. arg1 is caller stack
  for the first two sites and inline 0 for the last two. arg3 is inline 0/0/1/1.
- Callee 0x7cbe1c: 57 push edi; e89f000000 call 0x7cbec1; 6a01 push 1; 5f pop edi;
  393d0482b700 cmp dword ptr [0xb78204], edi; 7511 jne. First argument read is
  0x7cbe2d ff742408 push [esp+8]. The tested arg3 slot is
  0x7cbe3e 837c240c00 cmp [esp+0xc],0, followed by 0x7cbe54 753c jne 0x7cbe92.
- Verdict: the tested flag is an inline immediate, not a stable global. H1 rejected; H2 supported.
- Card A's prose table mislabeled site 0x7cbdf5 arg3 as 0x7cbdde; its JSON and raw bytes agree
  on 0x7cbded push 0. Lead uses the JSON/byte evidence.

## Card B — task 2230 — H3: hypotheses not separable
- Requested 80 turns; harness reported 26 turns, elapsed 514 s, OVERTIME: 8.57 min vs 8 min budget;
  agent reported 12 tool calls.
- 52 ret-first rows: all 16-byte windows verified against raw bytes; preceding ret within 64 bytes
  26/52, following ret within 64 bytes 23/52, both within 64 bytes 16/52, preceding 8 bytes all
  nop/int3 37/52. Card B's reported ret neighbor bytes and distance arithmetic were independently
  rechecked by lead.
- Four reported mid-instruction VAs: only 0x648340 is a true interior byte (offset 5 in a 6-byte
  add at 0x64833b). 0x6291d0 decodes as exact-start `a11449ac00 mov eax,[0xac4914]`, and
  0x62d760 also decodes as exact-start `c3 ret`. A byte-synchronized global disasm start set
  confirms 0x6291d0 and 0x62d760 are exact starts; 0x48db70 and 0x648340 are mid-instruction.
  Thus two of the four R374 "mid-instruction" labels are not reproducible from raw bytes.
- None of the four is a push imm32 operand interior; H2's specific mechanism is unsupported.
  H1's "no consistent upstream context" is also unsupported given 16/52 ret-tail pairs and the
  mixed boundary results. H3 accepted: byte windows do not separate H1 from H2.

## Lead checks
- 85/85 PASS: file hash, all 12 call/push byte anchors, callee cmp/jne and first read,
  Card A verdict/invariants/12 per-argument bytes, 52 Card B ret rows and neighbor arithmetic,
  4 Card B mid rows, R374 class partition, ret-distance histograms, exact-start discrepancy set,
  positive and negative controls, and mapping rejection for unmapped addresses.
- Card B invariant `resync_matches_r374` is FAIL inside its own result.json because its independent
  boundary check disagrees with R374; lead independently confirms the disagreement and does not
  adopt the R374 label.

## Controls and boundaries
No gamemd.exe launch, no whole-text detail, no dynamic inference, no gate or FACT_INDEX edits.
Two executor sessions completed; no orphan forensics process remained at closeout.
