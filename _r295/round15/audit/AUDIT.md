# R295 round15 cross-family audit (deepseek family, read-only)

AUDIT_VERDICT PASS

Scope: read-only recheck of card A, card B and lead rule-D artifacts. No file outside
this audit directory was written. No gamemd.exe launch. No whole-text detail disassembly.

Inputs audited (sha256, unchanged throughout): a/evidence_a.py
49fbdcd45f3173056b47436fcea5592251b06faf4a14ccad35f78e3c2facca8c,
a/result_a.txt 7867448f3d9dfc735e079da3124b848ff4e286418531c5662f5330cc08cb74f8,
a/SUMMARY_A.md 0e69a69ab36725d0e373803bdc22307632d5974de70e214c72b74a80bae37d12,
b/evidence_b.py 687a908df8fc63e4ab71ea72c76e311a3b77246514b3d6c9628fe11e0773dec7,
b/result_b.txt 2b4f121ea892cccb7ae5f835699c8b55d9d2ec28e123927a76554bff05f98b67,
b/SUMMARY_B.md af819284009d57e9cfbf91ecb9105050d11658243faef697e97a725230523498,
lead/lead_recompute.py 5bfbc366e9823e17d95e27811ede2c37a2144a8bf75f4c280d2c76b2298192c9,
lead/lead_recompute.txt 1476a93467c81f310277fff65559ace6560f6f04f9aa4c26a10401144e0bd96b.

## Claim 1 - strict predicate: 23 tables, 161 slot targets, 89 indirect stores

Verdict: PASS

Independent recompute from raw PE bytes plus _r281_lead/insn.tsv (not reusing any
subagent function):

| item | expected | measured |
|---|---|---|
| strict seven-slot tables | 23 | 23 |
| slot targets t+0..t+24 | 161 | 161 |
| store-form rows with value in table set | 89 | 89 |
| stores lacking a register base | 0 | 0 |
| distinct table values stored | 23 | 23 |
| negative structure 0x7eeb00 | FAIL | FAIL |

All 89 store sites are mov with a bracketed register destination (esi/ecx/edi/ebp/ebx/eax)
and a table base as the immediate value; no absolute-memory destination among them.

## Claim 2 - card A CALLER_VERDICT H2

Verdict: PASS

| item | card A | audit |
|---|---|---|
| decoded E8/E9 rows | 71538 | 71538 |
| reach pairs (per store) | 99 | 99 |
| reach pairs (per body) | n/a | 58 |
| distinct caller bodies | 37 | 37 |
| stores with caller / without | 41 / 48 | 41 / 48 |
| max coverage | 7 | 7 |
| bodies with coverage >= 45 | 0 | 0 |
| histogram 7:2 6:2 4:1 3:4 2:16 1:12 | yes | 7:2 6:2 4:1 3:4 2:16 1:12 (sum 37) |

Named callees: 0x7b4620 calls 190, 0x7b46f0 calls 908, 0x7b6760 calls 386,
0x7c8b3d calls 4498; store-bodies containing each callee target = 0 for all four,
confirming stores_reached=0. No caller body reaches 45 stores, so H1 is not met and
H2 is supported.

## Claim 3 - card B MUTATE_VERDICT H2

Verdict: PASS

| item | card B | audit |
|---|---|---|
| provenance candidates | 89 | 89 (all value stores) |
| lea/mov loads of table addr into a register | 0 | 0 |
| register destinations holding in-range immediate, whole corpus | n/a | 0 |
| qualifying in-place slot mutations | 0 | 0 |
| overlap of round13 stores with mutations | 0 | 0 |
| absolute-memory writes to a slot target | n/a | 0 |
| failed checks | 0 | 0 |

H2 supported and strengthened: no instruction anywhere in the 1392706-row corpus loads
a 0x7ee800..0x7eec00 immediate into a register, so the provenance-load precondition is
false globally rather than merely absent inside ret-bounded bodies. Bounded detail
decoding confirmed by code reading: detail=True is set once and applied only to at most
64 addresses in 16-byte read windows (evidence_b.py lines 289-308).

## Claim 4 - lead rule-D recompute 17 PASS 0 FAIL, both H2

Verdict: PASS

lead_recompute.txt contains exactly 17 PASS lines (3,4,6,8,10,12,15,19,31,32,33,36,37,
38,39,40,41) and 0 FAIL lines, ending with CALLER_VERDICT_H2 MUTATE_VERDICT_H2. Audit
recompute reproduces max_cover 7, bodies_ge_45 0 and qualifying mutations 0, so both
H2 verdicts are independently re-derived, not merely accepted from the transcript.

reach_pairs 58 (lead, aggregated once per call-into-body pair) versus 99 (card A,
aggregated per store reach instance) is confirmed as a bookkeeping difference: the same
37 caller bodies, the same 41/48 split and the same histogram follow from either
aggregation, so H1/H2 are unaffected.

## Claim 5 - positive and negative controls

Verdict: PASS

- call 0x5d0626 bytes e812851f00: rel32 0x1f8512, target 0x5d062b+0x1f8512 = 0x7c8b3d.
- store 0x5cbd8d bytes c70638e97e00: opcode c7 /0, modrm 06 = [esi] disp 0,
  immediate 0x7ee938. Register-indirect write of a table address confirmed.
- card B synthetic chain: mov eax,0x7ee938 then mov [eax+4],... yields effective
  0x7ee93c which is a slot target of 0x7ee938; chain_scan recovers exactly 1, PASS.
- negative pseudo-address 0x7eeb00: strict predicate FAIL, 0 stores, 0 callers.

## Claim 6 - no backticks, no invariant file touched

Verdict: PASS

Backtick byte 0x60 count = 0 in all eight round15 artifacts (a/evidence_a.py,
a/result_a.txt, a/SUMMARY_A.md, b/evidence_b.py, b/result_b.txt, b/SUMMARY_B.md,
lead/lead_recompute.py, lead/lead_recompute.txt). Invariant mtimes all precede the
round15 outputs: lead/LEAD_LOCK 20:07:07, lead/next_re_20261117_r14/R14_COMMON.md
20:07:06, STATUS_BOARD.md 20:07:07, COMPACT_STATE.md 20:07:20, re_atlas/LEDGER.md
2026-10-30. Card A/B outputs are 20:13, lead 20:20; no file outside this audit
directory has an mtime after 20:13:45, so no invariant file was modified by round15.

## Observations (non-blocking, no verdict change)

1. Scope boundary of the 23-table set. A 24th RTTI structure exists at 0x7eebd4
   (.?AVMSEngine@@, COL 0x806ce8, sig 0, cdoff 0, pchd signature 0). It is rejected
   only because slot 3 = 0x806c50 lies outside the 0x401000..0x7e1000 text band. The
   two corresponding stores 0x5d1b01 bytes c703d4eb7e00 and 0x5d1b39 bytes c706d4eb7e00
   are therefore excluded from the 89. Including both cannot flip either verdict: total
   stores would be 91 and the best possible caller coverage is 7 plus 2 = 9, still far
   below the 45 threshold. Recommend the strict predicate document the seven-slot
   text-band clause as a named exclusion rule.
2. ret-boundary bookkeeping. Card A reports 31082 (ret* only); card B and audit count
   31965 (ret* plus int3). Both produce the same 55 store bodies and the same histogram,
   so this is a counting-convention difference with no analytical effect.
3. Card B detail pass truncates the 89 step2 sites to the lowest 64 addresses before
   detail decoding. Since qualifying mutations are 0, no write address required
   confirmation and the truncation has no effect on the MUTATE_VERDICT.
4. Residual risk on the negative claim. H2 rests on absence of provenance loads. An
   address copied from pointer memory (mov reg,[mem] holding a table address) is not
   excluded by construction; card B's absolute-deref load form and the audit both return
   0 such loads, but the corpus alone cannot prove no such memory holds a table address.

## Minimal reproduction commands

    sha256sum _r295/round15/a/* _r295/round15/b/* _r295/round15/lead/*
    grep -c $'\x60' _r295/round15/a/result_a.txt _r295/round15/b/result_b.txt \
        _r295/round15/a/SUMMARY_A.md _r295/round15/b/SUMMARY_B.md
    grep -c '^PASS' _r295/round15/lead/lead_recompute.txt
    grep -c '^FAIL' _r295/round15/lead/lead_recompute.txt
    stat -c '%y %n' lead/LEAD_LOCK lead/next_re_20261117_r14/R14_COMMON.md \
        lead/next_re_20261117_r14/STATUS_BOARD.md
    python3 _r295/round15/a/evidence_a.py
    python3 _r295/round15/lead/lead_recompute.py

Cross-family note: cards A/B and lead rule-D were run by the primary family; this audit
is an independent deepseek-family recompute from raw PE bytes and the read-only corpus,
reusing no card function.
