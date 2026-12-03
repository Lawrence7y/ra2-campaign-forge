# R295 round16 cross-family audit (deepseek, read-only)

AUDIT_VERDICT PASS

Role audit. Family deepseek. Static only, no gamemd.exe launch, no invariant
writes. Rebuilt independently from raw PE bytes plus the read-only corpus; no
card function was imported or reused. Reproduce everything with one command:

    python3 _r295/round16/audit/recompute_audit.py

Full stdout of that single run is reproduced by the command itself; the run
emitted 208 lines and 35 of 35 audit checks passed, 0 failed.

## Inputs

| item | expected | measured | status |
|---|---|---|---|
| PE sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | MATCH |
| corpus sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | MATCH |
| corpus lines | 1392706 | 1392706 | MATCH |
| ImageBase | 0x400000 | 0x400000 | MATCH |

Strict table predicate rebuilt from the MSVC RTTI layout: at va the seven
dwords va+0..va+24 must all be in .text; va-4 is a COL whose signature dword
and ClassHierarchyDescriptor offset are 0; COL+12 is a TypeDescriptor in
.data/.rdata whose name starts with .?AV or .?AU and ends with @@; COL+16 is
a .rdata pointer to a dword 0. Table-list sha256 of the 23 base addresses is
3790e772825ef1e3f7f6535f4709b9437526c187753c0398d267a165d2ab65e0, identical to
card B.

## Claim 1: strict predicate rebuild

| quantity | expected | measured | status |
|---|---|---|---|
| tables | 23 | 23 | MATCH |
| slot entries (23 x 7) | 161 | 161 | MATCH |
| slot target values, distinct | 121 | 121 | MATCH |
| store hits | 89 | 89 | MATCH |
| store bodies | 55 | 55 | MATCH |
| callerless stores | 48 | 48 | MATCH |
| caller-having stores | 41 | 41 | MATCH |
| caller bodies | 37 | 37 | MATCH |
| 48 + 41 partition | 89 | 48 + 41 = 89 | MATCH |

Every card A and card B reported number in the claim set reproduces exactly
from raw bytes and the corpus. Slot index of every one of the 161 entries
lies in 0..6, so 23 tables x 7 slots is the full entry count.

## Claim 2: CALLERLESS_VERDICT = H1

| quantity | expected | measured | status |
|---|---|---|---|
| callerless stores | 48 | 48 | MATCH |
| callerless bodies | 32 | 32 | MATCH |
| bodies whose semantic entry is a slot target | 22 | 22 | MATCH |
| members within per-table offset t+0..t+6 | (asked) | 22 of 22, all at offset 0 | MEASURED |

The 22 semantic entries, independently listed and each confirmed as a true
slot target of a strict table (owner table in parentheses):

    0x5cb540 (0x7ee814)  0x5ceb60 (0x7ee8e8)  0x5ceb80 (0x7ee910)
    0x5cebd0 (0x7ee938)  0x5cec20 (0x7ee960)  0x5cec70 (0x7ee988)
    0x5cecb0 (0x7ee9b0)  0x5ced10 (0x7ee9d8)  0x5ced40 (0x7eea00)
    0x5ced70 (0x7eea2c)  0x5d16c0 (0x7eeb74)  0x5d1710 (0x7eeb54)
    0x5d1760 (0x7eeb94)  0x5d17b0 (0x7eeb34)  0x5d1800 (0x7eebb4)
    0x5d1850 (0x7eeb14)  0x5d18a0 (0x7eeab4)  0x5d18f0 (0x7eea94)
    0x5d1940 (0x7eead4)  0x5d1990 (0x7eea74)  0x5d19e0 (0x7eeaf4)
    0x5d1a30 (0x7eea54)

Each of the 22 sits at offset 0 of its owning table. So all 22 are inside the
t+0..t+6 window, and more narrowly all 22 are exactly at t+0. This is the
strongest form of the claim: not merely near a slot, but the canonical
first-slot constructor entry.

Probe 0x5cb540: body 0x5cb530..6075745, prev ret 0x5cb52f, store at 0x5cb543
with bytes c70614e87e00, immediate 0x7ee814, which is t+0 of table 0x7ee814.
Entry bytes at 0x5cb540: 568bf1c70614e87e (push esi; mov esi, ecx;
mov dword ptr [esi], 0x7ee814). Slot target YES, owner 0x7ee814. MATCH.

Probe 0x5cebd0: body 0x5cebc6..6089749, prev ret 0x5cebc5, store at 0x5cebd6
with bytes c70610e97e00, immediate 0x7ee910. Entry bytes at 0x5cebd0:
568bf18b461cc706. Slot target YES, owner 0x7ee938, offset t+0. MATCH.

The ret byte plus one correction reproduces card A: a c2 ret advances 3, a c3
ret advances 1, then the candidate is snapped forward to the next corpus
instruction boundary skipping 0x90. All 32 callerless bodies land on a corpus
boundary under this rule.

## Claim 3: CROSS_TYPE_VERDICT = H1

| quantity | expected | measured | status |
|---|---|---|---|
| caller bodies | 37 | 37 | MATCH |
| bodies with 2 or more distinct RTTI names | 17 | 17 | MATCH |
| max distinct names in one body | 7 | 7 | MATCH |
| top caller 0x4f1cdb stores | 6 | 6 | MATCH |
| top caller 0x4f1cdb distinct vts | 5 | 5 | MATCH |
| top caller 0x4f1cdb distinct names | 5 | 5 | MATCH |

Top caller 0x4f1cdb writes 0x7ee8e8, 0x7ee988, 0x7ee9b0, 0x7eea2c, 0x7eebe4,
giving MSAnim, MSBinkAnim, MSVQAnim, MSPCXAnim, DynamicVectorClass of MSSfx.

Mis-pairing check, independent of card A: for every one of the 89 stores the
immediate value written equals a table base, the owning COL recovered from
that base minus 4 is the table own COL, and the RTTI name read through
COL+12 is that table own TypeDescriptor name. Store name mispairings 0. The
23 COLs are pairwise distinct, so a name can never be attributed to the wrong
table. The immediate field bytes in the instruction also contain the little
endian base for all 89 stores (mismatch 0). No mis-pairing exists.

## Claim 4: PTR_PROVENANCE_VERDICT = H2

| quantity | expected | measured | status |
|---|---|---|---|
| .data/.rdata aligned dwords equal to any table base | 0 | 0 | MATCH |
| .data/.rdata unaligned dwords equal to any table base | 0 | 0 | MATCH |
| .text raw LE occurrences of table bases | 89 | 89 | MATCH |
| of those, immediate field | 89 | 89 | MATCH |
| of those, displacement field | 0 | 0 | MATCH |
| of those, other | 0 | 0 | MATCH |
| pointer sites | 0 | 0 | MATCH |
| pointer-site loads | 0 | 0 | MATCH |
| qualifying chains | 0 | 0 | MATCH |

Rebuilt independently by scanning the raw .data and .rdata section bytes for
the little endian form of each of the 23 bases (zero hits, aligned and
unaligned), and the raw .text bytes for the same patterns (89 hits, all
falling inside an instruction whose operand text ends in the matching
immediate, none in a bracket displacement, none other). The 89 raw .text hit
addresses are exactly the 89 store instruction addresses from claim 1, so
every table-base byte pattern in code is one of the vt store immediates and
nothing else. With zero pointer sites there are zero pointer-site loads and
zero chains. H2 is the correct verdict.

## Claim 5: controls

| control | expected | measured | status |
|---|---|---|---|
| 0x7ee94c is NOT a slot target of 0x7ee938 | NOT a slot | not in the 161 target values; table 0x7ee938 slots are 0x5cebd0,0x5ceac0,0x5cead0,0x5ceb20,0x5cbda0,0x5cc110,0x5cbcb0 | MATCH |
| 0x5cebd0 is a slot target owned by 0x7ee938 | YES | YES, offset t+0 | MATCH |
| 0x7eeb00 strict RTTI fails | FAIL | FAIL, 0 tables, not a slot target | MATCH |
| synthetic pointer site recovers exactly one chain | 1 load, 1 chain | 1 load, 1 chain, effective 0x7ee93c | MATCH |
| 0x5cbd8d bytes c70638e97e00 writes 0x7ee938 into [esi] | YES | bytes c70638e97e00, mov dword ptr [esi], 0x7ee938 | MATCH |

Note on 0x7ee94c: it is base 0x7ee938 plus 0x14, so it is a slot address of
that table, but it is not a slot target value and not one of the seven
function pointers stored in that table. Card A negative control is correct as
worded (not a slot target). See observation O1.

## Claim 6: hygiene

| item | expected | measured | status |
|---|---|---|---|
| byte 0x60 (backtick) in evidence_a.py | 0 | 0 | MATCH |
| byte 0x60 in result_a.txt | 0 | 0 | MATCH |
| byte 0x60 in SUMMARY_A.md | 0 | 0 | MATCH |
| byte 0x60 in evidence_b.py | 0 | 0 | MATCH |
| byte 0x60 in result_b.txt | 0 | 0 | MATCH |
| byte 0x60 in SUMMARY_B.md | 0 | 0 | MATCH |

Invariant mtimes at audit time (epoch seconds), all older than the round16
artifacts (a 1796301049, b 1796301130), so round16 work did not touch them:

| invariant | mtime | size |
|---|---|---|
| lead/next_re_20261117_r14/R14_COMMON.md | 1796300796 | 3378934 |
| lead/LEAD_LOCK | 1796300797 | 2468543 |
| lead/next_re_20261117_r14/STATUS_BOARD.md | 1796300797 | 45081 |
| lead/next_re_20261117_r14/BOARD_ARCHIVE.md | 1796298311 | 2587872 |
| re_atlas/LEDGER.md | 1793315348 | 397746 |

The auditor wrote only _r295/round16/audit/recompute_audit.py and this file.

## Observations (do not change the verdict)

O1. Two different slot sets share one name in the claim set. Card A uses slot
targets as the 161 stored function addresses (121 distinct values). Card B
uses slot addresses as table base plus 0,4,..,24 (161 distinct addresses).
The claim-set sentence slot entries t+0..t+24 = 161, distinct slot addresses
121 mixes the two: entries 161 is common, but 121 is the distinct-value count,
while distinct addresses are 161 and 161 values never coincide with any of the
161 addresses. Both cards are internally consistent under their own
definitions; only the shared prose is ambiguous. Measured both ways here.

O2. Card A sevenslot column is uniformly YES for all 22 members and therefore
adds no discrimination: because each member sits at offset 0, it is trivially
inside its own table t+0..t+6. The informative fact is the offset-0 result
reported above, not the sevenslot flag.

O3. Card A and card B derive bodies differently. Card A uses ret-only
boundaries (31082). Card B also treats int3 and call as boundaries (31965).
Card A ret-only rule independently reproduces 89, 55, 48, 41, 37 and 32
exactly, so the two derivations do not diverge on the quantities in the claim
set. Because card B has zero pointer sites, its wider boundary rule has no
effect on its verdict.

O4. Card B scans raw bytes only for exact dword equality to a table base. That
is the right test for a stored vtable pointer and it returns zero across the
whole of .data and .rdata, which is a strong constructive negative. A stored
pointer computed at runtime (base plus a nonzero addend, or base built by
arithmetic) would not be found by this scan, so H2 is established for
stored-immediate provenance only. Card B does not overclaim beyond that.

## Verdict

AUDIT_VERDICT PASS

All six claim groups reproduce from raw PE bytes and the read-only corpus. No
card number was found to be wrong. The only substantive remarks are the
naming ambiguity O1 and the redundant sevenslot flag O2, neither of which
changes any card verdict.

DONE
