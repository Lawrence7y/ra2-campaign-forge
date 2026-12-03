# R295 round14 evidence: COL vtable slot rewrite scan

## Questions and discriminating observations

Q-A: do any decoded instructions write an immediate value into the seven slot dwords of the 23 strict COL-prefixed virtual tables, that is, to absolute targets table+0 through table+24. Discriminator: the decoded destination operand must be an absolute bracketed address in that target set; mov dword ptr [esi], 0x7ee938 has 0x7ee938 as a VALUE stored into an object field and is not a slot write.
Q-B: independently, does such a zero-hit result reflect a detector failure, and are there text-address writes into slots. Discriminators: forced out-of-set positive target with two known absolute stores, known store 0x5cbd8d, call control 0x5d0626 to 0x7c8b3d, pseudo-address 0x7eeb00, raw c7 05 and a3 encoding cross-check, and full corpus line/sha identity.

## Delivery summary

Free exec #1468 hy4flash-free, 15 turns, 225 seconds, no OVERTIME: _r295/round14/a/evidence_a.py, result_a.txt, SUMMARY_A.md, SLOT_REWRITE_VERDICT=H2.
Free exec #1469 hy4flash-free, 48 turns, 343 seconds, no OVERTIME: _r295/round14/b/evidence_b.py, result_b.txt, SUMMARY_B.md, SLOT_CONTEXT_VERDICT=H2.
DeepSeek audit #1470, 22 turns, 725 seconds, OVERTIME note 12.08 min versus 8 min: _r295/round14/audit/AUDIT.md, AUDIT_VERDICT=PASS, per-claim verdicts PASS with four non-blocking contradictions.
Lead rule-D recompute _r295/round14/lead/lead_audit_recompute.py: 18 PASS 0 FAIL. Lead independent detector _r295/round14/lead/lead_recompute.py: 12 PASS 0 FAIL.

Artifact sha256:
evidence_a.py 97fc1825c7d24c07f31b3ec98e492747f0a22af1784a1aeb381acdc9502f7478
result_a.txt 70e0e18bc603600bc7c09d1ac428ad85a447296f7cc5aa66f1344970efa8a78b
SUMMARY_A.md 93821d4423768625093d9250a54065f7fa0ccc77f068bee6dcb557560eb57698
evidence_b.py 91ce5f0103856a23741d809fa4bbd877dd82bd4ad0cbd791150b9741768ddc4b
result_b.txt f233e851abd844fbd1f89c8ae09832fe958257961bc9eb952441ee4eafcc25a4
SUMMARY_B.md d37719490a468f2e019c737c990cea2a017c77aa1d5330c14a653f8e7cc4232a
AUDIT.md 33424196342e5db0ffc6bcd011c1e7a4c021513d26f62f8441719521f3b9eb23
lead_recompute.py 1d361366976dac1a07ff971fc092cfae4d32a16f1f48b0b2ab03fd7527216d6e
lead_recompute.txt 25fd3f7b939e897bc400c67fc6e5154bcf261bfba9df875587a979dfcce5d1ed
lead_audit_recompute.py add3d9bb6d6cdc9854590d6d3d438657b0bec66b36672f5a655e275b85fe8500
lead_audit_recompute.txt f93abea287475a05c479518fb4b0e72b12249a6aebdfaa4af15670833649760a

## Result

The strict raw seven-slot plus RTTI predicate returns 23 valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, giving 161 slot target addresses. The corpus contains 1,392,706 decoded rows and 889 decoded absolute immediate-to-memory writes, but zero write to any of the 161 slot addresses and zero writes of a text immediate into any slot. Slot_REWRITE_VERDICT=H2 and SLOT_CONTEXT_VERDICT=H2: no decoded in-place slot rewrite exists in this static corpus. The 89 round13 table-address stores all use register-indirect destinations; they are out-of-line vt pointer initializations of object fields, not slot writes. Six bracketed absolute operands inside the range are floating-point reads: 0x5cb1c6 fdiv qword ptr [0x7ee800], 0x5cb200, 0x5cb220 and 0x5cb240 fld qword ptr [0x7ee808], 0x5ce12a and 0x5ce222 fmul dword ptr [0x7eea24].

Positive controls: forced target 0x87e848 recovers two real absolute stores at 0x409393 bytes c7 05 48 e8 87 00 c0 93 40 00 and 0x4093a1 bytes c7 05 48 e8 87 00 f0 93 40 00; known store 0x5cbd8d bytes c7 06 38 e9 7e 00 decodes to mov dword ptr [esi], 0x7ee938; call control 0x5d0626 bytes e8 12 85 1f 00 has rel32 target 0x7c8b3d. Negative control 0x7eeb00 has COL 0x5d14a0 in .text, invalid signature 0x6c8b5553, empty TypeDescriptor name, structural FAIL, and zero slot hits. Raw-byte encoding cross-check: c7 05 plus each slot target occurs 0 times, a3 plus each slot target occurs 0 times, against 1971 c7 05 and 7731 a3 encodings in .text.

## Audit precision notes, independently recomputed by lead

C1: the self-attested result-file sha256 lines are stale. Card A records 2fbde828... for result_a.txt while disk is 70e0e18b... and no prefix hashes to the recorded value; card B records 98bdeb08... which is the sha256 of the first 6330 bytes of the 6472-byte result file. SUMMARY hashes match. This is a bookkeeping defect only; all measured numbers stand.
C2: lead and both cards contain a zero-hit tautological check, so FAILED_CHECKS 0 must rely on the informative controls, which independently pass.
C3: negative control 0x7eeb00 is table 0x7eeaf4 plus 12 and therefore inside the accepted target set; it still fails RTTI and has zero hits, but is weaker than a true out-of-set address.
C4: card A raw-byte 89 rows and round13 89 stores are the same set, not two independent measurements.
Near miss: 0x7eebd4 .?AVMSEngine@@ passes all RTTI clauses but has slot3 0x806c50 in .rdata, so the seven-text-slot predicate is non-vacuous.
Audit slip: AUDIT.md states .text byte coverage 4060045; lead recomputes section raw bytes 4063232 from raw start 0x1000 through raw end 0x3e1000. This does not affect any verdict because both cards and lead use the corpus, which contains all decoded rows.

## Boundaries

No FACT_INDEX or gate changes. No gamemd.exe launch, no whole-text detail disassembly, no invariant edits before this evidence file, no meta-audit topics, no dynamic or runtime identity claims. Static PE and corpus evidence only. No orphan processes at closeout.
