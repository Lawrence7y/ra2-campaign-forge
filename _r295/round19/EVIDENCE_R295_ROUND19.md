# R295 round19 evidence: table-base store ownership and C16 byte-claim adjudication

## Questions and discriminators

Q-A: for the 80 immediate stores of a strict COL vtable base into a register-relative address, what owns each store, and do the two non-frame ebp stores at 0x5cf987 and 0x76c3c1 belong to one shared constructor? Discriminator: the base-register establishment chain; a `mov ebp,esp` / `lea ebp,[esp...]` would mean a stack slot, while `mov ebp,ecx` plus `add ebp,0x54` or `lea ebp,[esi+0x494]` means an object member.

Q-B: do the two edited byte-string claims in sections 348 and 350 still match the actual binary bytes? Discriminator: raw C-string bytes at 0x81c320 and the string referenced by `push 0x840bdc` at 0x6be04b.

## Input integrity

- Binary sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines.
- Symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- check_disc.py sha256 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153, unchanged.
- No gamemd.exe launch, no whole-text detail disassembly, no invariant/gate/FACT_INDEX edits, no orphan processes.

## Card A (task 1489, hy4flash-free, 20 turns, 260 s, no overtime)

Deliverables: _r295/round19/cardA/evidence_a.py, result_a.txt, SUMMARY_A.md. Script sha256 49b334b4128bc4451eb6ffbb32fce1daac083d1a08972043d7891d4ea6d05a5e; result sha256 022f4f1e2f0870151784f1a988283ee0b89433bcba3368bdf2c897fc7dc89700; summary sha256 565e3f34a2d1e95678c79f70fb7bad7a2080a233669b47e4a9f16bd52056ce73.

- Strict tables 23, distinct slot values 121, stores 80; base histogram esi 70, edi 5, ecx 2, ebp 2, ebx 1.
- Classification histogram: OTHER_REGISTER_BASE 76, THIS_MEMBER 4, STACK_FRAME 0, UNKNOWN 0.
- Two ebp stores: 0x5cf987 bytes c7450014eb7e00, table 0x7eeb14, RTTI DynamicVectorClass PAVMapSelection, established by mov ebp,ecx then add ebp,0x54; 0x76c3c1 bytes c7450054ea7e00, table 0x7eea54, RTTI DynamicVectorClass PAVMSSfxEntry, established by lea ebp,[esi+0x494].
- OWNER_VERDICT: DISTINCT_OBJECTS; different functions, tables, RTTI names and member offsets (0x54 vs 0x494).
- Positive control 0x5cbd8d c70638e97e00 recovered; negative fake table 0x7eeb00 gives 0 tables and 0 stores; 251 cited-byte selfchecks, 0 mismatches.
- Caveat: 66 of the 70 esi stores have a mov esi,ecx establishment but are labelled OTHER_REGISTER_BASE by the card's explicit rule.

## Card B (task 1490, hy4flash-free, 18 turns, 143 s, no overtime)

Deliverables: _r295/round19/cardB/evidence_b.py, result_b.txt, SUMMARY_B.md. Script sha256 9af224c96a44759d1cf773f6c12c09282af83ea0023494cb924f48475b99b0c2.

- AUDIT_VERDICT: MISQUOTED_BINARY. Both edited claims lost a trailing LF that is still present in the binary.
- VA 0x81c320 file offset 0x41c320 bytes 20 20 20 20 20 52 65 6c 65 61 73 69 6e 67 20 25 73 0a 00, i.e. five spaces then Releasing percent-s then 0x0a then NUL.
- VA 0x6be04b disassembles as push 0x840bdc then call 0x4068e0. VA 0x840bdc file offset 0x440bdc bytes 4d 61 69 6e 5f 47 61 6d 65 0a 00, i.e. Main_Game then 0x0a then NUL.
- Current R14_COMMON.md has three occurrences without LF; the baseline backup R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak retains old LF forms.
- Body sizes: section 348 13708 to 13706 (-2 = one escape pair); section 350 12676 to 12664 (-12 = six escape pairs).
- Recommendation: restore the deleted escape pairs, not re-pin C16 floors to the shrunken sizes.

## DeepSeek cross-family audit (task 1491, 21 turns, 115 s, no overtime)

Deliverable: _r295/round19/audit/AUDIT.md, sha256 2c5860c2...64ae9e1a. V1 through V12 all PASS; AUDIT_FINAL MISQUOTED_BINARY. It confirmed the binary identity, corpus identity, both ebp byte sequences and no frame establishments, strict-table rebuild, store histogram, string bytes, section deltas, and that no managed file was edited. Three caveats were recorded: RTTI names in card A are normalized short forms; this-derived shorthand of 74 is looser than the measured establishment counts; only two ebp windows were independently frame-scanned by the auditor.

## Lead rule-D recompute (independent script)

_r295/round19/lead/lead_recompute.py and lead_stdout.txt: 25/25 PASS. It rebuilt 23 strict tables, 121 distinct slot values, disjoint address/value sets, 80 stores, base histogram esi 70 / edi 5 / ecx 2 / ebp 2 / ebx 1, both ebp store bytes and distinct raw RTTI names .?AV?$DynamicVectorClass@PAVMapSelection@@@@ and .?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@. It verified no frame establishment of ebp from esp in either window, the Main_Game LF bytes, the Releasing LF bytes, push operand 0x840bdc, section deltas, and the five restoration lines 19909 / 19983 / 19985 / 19987 / 19995 where the baseline has the LF pair and the current file does not.

Audit caveat adjudication: 66 of 70 esi stores have a direct mov esi,ecx establishment in their window; 2 ecx stores and 2 ebp stores complete the raw this-derived candidates. The audit's 74 is a loose shorthand, while the card's 4 is a strict classification label. Both numbers are recorded; no conflation. RTTI short names in card A normalize to the raw MSVC names by adding the .?AV prefix and trailing @@.

## Verdicts

- OWNER_VERDICT: DISTINCT_OBJECTS. The two non-frame ebp stores are independent object member writes, not one shared constructor.
- BYTE_CLAIM_VERDICT: MISQUOTED_BINARY. Sections 348 and 350 lost LF escapes that the binary still has. The old quoted forms match the binary; the edited forms do not.
- Gate action: do not re-pin C16 floors to 13706 and 12664 as a benign cleanup. Restore the deleted escape pairs so the body sizes return to the already pinned floors 13708 and 12676 and the C16 failure disappears without floor changes. C16b 48 unpinned sections 416..463 remain a separate deliberate pinning decision.

## Boundaries

All claims are static and byte-level. No runtime object identity is claimed. No live gate edit or FACT_INDEX change was made. F23/F35 grades, C10 GATE_VER and C11 twelve-claim ids were not re-adjudicated this round. Runtime container values, object identity and register-call landing points remain with win-main.
