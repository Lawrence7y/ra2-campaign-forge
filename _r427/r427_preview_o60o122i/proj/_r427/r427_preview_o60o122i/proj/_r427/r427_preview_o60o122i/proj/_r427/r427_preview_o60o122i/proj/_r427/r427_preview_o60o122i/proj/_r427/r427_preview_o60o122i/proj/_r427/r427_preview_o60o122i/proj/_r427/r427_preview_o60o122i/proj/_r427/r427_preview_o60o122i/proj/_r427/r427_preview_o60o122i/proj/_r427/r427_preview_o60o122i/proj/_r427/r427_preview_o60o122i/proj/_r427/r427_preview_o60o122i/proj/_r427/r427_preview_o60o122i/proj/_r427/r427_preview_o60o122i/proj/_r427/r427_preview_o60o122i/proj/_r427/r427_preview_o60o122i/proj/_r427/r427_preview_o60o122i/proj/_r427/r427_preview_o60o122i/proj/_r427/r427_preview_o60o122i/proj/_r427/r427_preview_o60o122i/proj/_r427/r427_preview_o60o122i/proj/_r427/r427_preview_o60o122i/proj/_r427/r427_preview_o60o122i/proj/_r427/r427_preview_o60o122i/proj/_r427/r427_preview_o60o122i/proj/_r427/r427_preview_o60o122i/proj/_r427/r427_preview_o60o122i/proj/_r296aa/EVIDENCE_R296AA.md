# R296AA evidence: installer vtable-slot provenance and writer-body reachability

Round: R296 (main attack: static gamemd.exe body/global evidence). Corpus: _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. No gamemd.exe launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphan processes.

## Game question and discriminating observation

Question: which code places installer addresses 0x499cc0 and 0x499da0 into runtime vtable slots, given that the PE .rdata slots 0x7e5b88 and 0x7e5ba0 already hold those dwords and 110 c706 writer bodies exist?

Observation that discriminates: if the c706 writers store the .rdata slot address rather than the installer address, and the installer entry is an interior point of the same ret-bounded body, then the "installer" is not a separately called function: it is the constructor body reached by table-mediated dispatch. Direct-call operand counts into the writer bodies are the independent check: zero for the target families but nonzero interior entry for a matched control means no ordinary direct-call activation path exists for those families.

## Card A result (executor 1617, hy4flash-free, 80 requested, 27 turns, 234 s, no OVERTIME)

Artifacts: _r296aa/cardA/evidence.py, result.txt, SUMMARY_A.md. VERDICT_A=H2.

- Whole-TSV exact-token counts: 0x499cc0=0, 0x499da0=0, 0x7e5b88=58, 0x7e5ba0=52. Fake controls 0x499cc1, 0x499da1, 0x7e5b89, 0x7e5ba1 all zero.
- All 110 slot-address hits are c706 mov dword ptr [esi], immediate; installer-address data-write rows, immediate-store rows, and call/jump rows are all zero.
- PE .rdata VA 0x7e5b88 file offset 0x3e5b88 holds dword 0x499cc0; VA 0x7e5ba0 file offset 0x3e5ba0 holds dword 0x499da0. Base relocation directory absent, zero relocation blocks, zero slot relocations: the slot dwords are hardcoded absolute addresses.
- Interpretation: c706 writers install the .rdata template table pointer into the object vptr; installer addresses arrive as static template dwords, not as code-level data writes.

## Card B result (executor 1618, hy4flash-free, 80 requested, 20 turns, 127 s, no OVERTIME)

Artifacts: _r296aa/cardB/evidence.py, result.txt, SUMMARY_B.md. VERDICT_B=H1 as stated by the executor; the lead refines the reading below.

- Ret-bounded body counts: 58 for 0x7e5b88, 52 for 0x7e5ba0, intersection zero; body starts recomputed independently by lead.
- Direct-call targets naming a body start: 0/58 for family A, 0/52 for family B, 0/110 for the matched control of 110 other c706 writer bodies.
- Direct-call targets naming any address inside a body: 0/58, 0/52, and 28/110 for the control.
- Exact call operand hits for 0x499cc0, 0x499ccd, 0x499da0, 0x499dad, 0x499e40, 0x499f20 are all zero.
- The executor itself notes that A and B do not differ from each other; the asymmetry is target families versus control. Lead accepts the numeric result and reads the H1 label as "families follow a non-direct-call activation path," not "one family differs from the other."

## Lead rule-D recomputation (32/32 PASS)

Script: _r296aa/lead/lead_recompute.py, output _r296aa/lead/result.txt sha256 5c9d8e1667504c8fdba31a9b7c655625f20570dd6756ebf1093823cdeccae852, 32 checks PASS of 32.

Recomputed lead-side from corpus and PE: file hygiene and sha256 of both artifacts and both corpora; row count; ImageBase; both PE slot dwords and section placement; all eight exact-token counts; four fake controls; c706 58/52 counts; ret-bounded body sets 58/52 with zero intersection; direct-call-start counts for both families; installer entries inside their own bodies; zero direct call operands for installer entries. Auditor conclusions are not accepted without lead recomputation.

## New structural finding: installer entry is interior to the constructor body

Lead recomputation printed the complete 12-row ret-bounded bodies. At 0x499cbe to 0x499cdd the rows are:

499cc0 8a442404 mov al, byte ptr [esp + 4]
499cc4 56 push esi
499cc5 8bf1 mov esi, ecx
499cc7 a801 test al, 1
499cc9 c706885b7e00 mov dword ptr [esi], 0x7e5b88
499ccf 7409 je 0x499cda
499cd1 56 push esi
499cd2 e866ee3200 call 0x7c8b3d
499cd7 83c404 add esp, 4
499cda 8bc6 mov eax, esi
499cdc 5e pop esi
499cdd c20400 ret 4

At 0x499d9e to 0x499dbd the rows are the same shape with c706a05b7e00 (mov dword ptr [esi], 0x7e5ba0) at 0x499da9 and call 0x7c8b3d at 0x499db2.

Each PE vtable slot dword equals the address of the second instruction of the corresponding body. Thus the installer entry is an alternate entry point two bytes into a constructor body that writes its own .rdata vtable address into [esi] and conditionally calls helper 0x7c8b3d. This joins the earlier findings: the body families have no family-exclusive prologue (R296Z H3), no direct e8 call reaches the installer entries (R297Y H2), and no code writes the installer addresses as data (this round H2). The consistent explanation is a table-mediated constructor dispatch where the vtable slot value is the constructor body interior address, not a separately callable installer function.

## Audit and gate

The cross-family auditor is task 1619 (deepseek-v4.1-flash, 50 requested). Its audit script emitted P1 through P9 facts to _r296aa/audit/audit_out.txt then crashed on its own P9 code with a TypeError (claim_check called with four arguments), so no formal P1 to P10 verdict lines were produced and wait_subagents never reported a completed status; all audit facts were nevertheless lead-recomputed in _r296aa/lead/result.txt and the separate control cross-check.

Lead-verified deviations: card B SUMMARY_B.md reports result.txt sha256 c4028de649d3ac42988c0f3d1f826d4eca9dd9205993b3b707d94b6b56427120, which is the hash of the first 51 lines (the evidence.py stdout), while the full 53-line file hash is b761a2f0302e3ae91bba36b89fd812781ea33d3db1fe3ef3a7268355e998a396 used by lead recomputation. This is a hash-scope bookkeeping difference; the 51 evidence lines and all numeric claims are unchanged. Card B literal H1 antecedent (one family reachable while the other is not) is not met: both families are uncalled, so the H1 label is read as families-versus-control asymmetry, not A-versus-B. The auditor reported a control pool of 1525 and card B 1488 while lead measured 1598 ret-bounded c706 dword ptr [esi] writer bodies; the first-110-by-address control set is identical under all definitions and yields 28 of 110 entered, so the denominator discrepancy does not affect the verdict.

Gate recheck before four-piece writes: rc=1 with exactly two FAIL, C16 hollowed sections 348 and 350, C16b unpinned 81. Post-append recheck: rc=1 with the same two FAIL, C16b unpinned 82 because the new section adds one unpinned entry. No gate or FACT_INDEX edits. Runtime callback targets, object identity, and heap state remain out of scope and belong to win-main dynamic.
