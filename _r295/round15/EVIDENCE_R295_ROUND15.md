# R295 round15 evidence: vt store caller chain and in-place slot mutation scan

## Questions and discriminating observations

Q-A: are the 89 round13 out-of-line vt pointer stores reached through a dedicated per-table constructor or a shared allocator path. Discriminator: decoded instruction-boundary E8/E9 calls whose rel32 target lands inside the ret-bounded body containing a store, with the ret byte plus one start correction. H1 if one caller body reaches at least 45 stores, H2 if no caller body does.

Q-B: do any decoded writes mutate a slot in place via a register-indirect destination whose base register carries table base provenance in the same ret-bounded body. Discriminator: a lea or mov loads a table address into the destination base register earlier in the same body and a following write uses that register. H1 if at least one qualifies, H2 if none and controls pass.

## Delivery summary

Free exec #1472 hy4flash-free, 1 turn, 741 seconds, OVERTIME note 12.35 min versus 8 min budget: _r295/round15/a/evidence_a.py, result_a.txt, SUMMARY_A.md, CALLER_VERDICT H2.
Free exec #1473 hy4flash-free, 19 turns, 308 seconds, no OVERTIME: _r295/round15/b/evidence_b.py, result_b.txt, SUMMARY_B.md, MUTATE_VERDICT H2.
DeepSeek audit #1474, 24 turns, 264 seconds, no OVERTIME: _r295/round15/audit/AUDIT.md, AUDIT_VERDICT PASS, six per-claim PASS and three non-blocking notes.
Lead rule-D recompute _r295/round15/lead/lead_recompute.py: 17 PASS 0 FAIL, both H2 independently reproduced.
Lead audit-note recompute: 3 PASS 0 FAIL on the three audit observations.

Artifact sha256:
evidence_a.py 49fbdcd45f3173056b47436fcea5592251b06faf4a14ccad35f78e3c2facca8c
result_a.txt 7867448f3d9dfc735e079da3124b848ff4e286418531c5662f5330cc08cb74f8
SUMMARY_A.md 0e69a69ab36725d0e373803bdc22307632d5974de70e214c72b74a80bae37d12
evidence_b.py 687a908df8fc63e4ab71ea72c76e311a3b77246514b3d6c9628fe11e0773dec7
result_b.txt 2b4f121ea892cccb7ae5f835699c8b55d9d2ec28e123927a76554bff05f98b67
SUMMARY_B.md af819284009d57e9cfbf91ecb9105050d11658243faef697e97a725230523498
AUDIT.md 7fa45b92cedac6f2ef5053e526de6fb4f7b338f4ca3c35226f7fcb334369e242
lead_recompute.py 5bfbc366e9823e17d95e27811ede2c37a2144a8bf75f4c280d2c76b2298192c9
lead_recompute.txt 1476a93467c81f310277fff65559ace6560f6f04f9aa4c26a10401144e0bd96b

## Result A: caller chain

Strict raw seven-slot plus RTTI predicate yields 23 COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, 161 slot targets. The corpus contains 1392706 decoded rows and 89 stores of a table address as the immediate VALUE into a register-indirect destination, spread over 55 ret-bounded bodies. There are 71538 decoded E8/E9 rows. Of the 89 stores, 41 have at least one caller whose target lands in the store body and 48 have none. There are 37 distinct caller bodies. Maximum coverage by any single caller body is 7 stores, and zero bodies reach the H1 threshold of 45. Coverage histogram: cover 7 with 2 bodies, 6 with 2, 4 with 1, 3 with 4, 2 with 16, 1 with 12. The four named round13 callees 0x7b4620, 0x7b46f0, 0x7b6760 and 0x7c8b3d have decoded call counts 190, 908, 386 and 4498 respectively but reach zero stores. Top caller bodies include 0x5add10 and 0x5ade20 each covering 7 stores across 7 tables, and 0x4f1cdb and 0x7681e0 each covering 6 stores across 5 tables. CALLER_VERDICT H2: no single shared allocator or constructor path dominates; the stores split across dedicated per-table entries.

## Result B: register-indirect slot mutation

The same strict predicate yields 23 tables and 161 slot targets. Step 2 finds 89 provenance candidates: every candidate is a decoded mov with a register-indirect destination and a table address as immediate value, identical to the round13 store set. There are zero lea or mov instructions that load a table address into a destination base register in the corpus, so zero candidates have table base provenance and zero qualify as in-place slot mutations. Overlap between the round13 stores and the mutation set is zero. Raw byte cross-check: 89 little-endian table address occurrences in .text all fall in immediate fields, zero in displacements, zero other. Bounded detail decoding with capstone detail True was applied only to at most 64 candidate addresses in 16-byte windows; no whole-text detail disassembly was performed. MUTATE_VERDICT H2.

## Controls

Positive call control 0x5d0626 bytes e8 12 85 1f 00 has rel32 0x1f8512 and targets 0x7c8b3d. Positive store control 0x5cbd8d bytes c7 06 38 e9 7e 00 decodes to mov dword ptr [esi], 0x7ee938 with esi-relative destination disp 0. Card B synthetic chain mov eax,0x7ee938 then mov [eax+4],imm has effective address 0x7ee93c inside the 0x7ee938 slot target set and is recovered by the provenance step. Negative control 0x7eeb00 fails strict RTTI with zero stores and zero caller hits. Ret correction self-test on a C2 body passes.

## Audit notes, independently recomputed by lead

N1: the 24th RTTI structure 0x7eebd4 with name .?AVMSEngine@@ is excluded from the strict 23 because slot3 is 0x806c50 in .rdata, outside the text band, not because of an invalid structure. Relaxing the slot-band clause yields 24 tables and 91 stores with maximum caller coverage 9 and zero bodies at 45, so no H verdict changes. This is count neutral.
N2: ret boundary count is 31082 for ret-only instructions and 31965 including int3; the 55 store bodies and the coverage histogram are identical under both conventions. Pure counting difference.
N3: the negative-result residual path of loading a table address from pointer memory and then writing through it is not constructively excluded by the static corpus; card B absolute dereference load forms and the audit check are both zero. This is an evidence-strength boundary, not a defect.

## Boundaries

No FACT_INDEX or gate changes. No gamemd.exe launch, no whole-text detail disassembly, no invariant-file edits before this evidence file, no meta-audit topics, no dynamic or runtime identity claims. Static PE and corpus evidence only. No orphan processes at closeout. Card A reported an internal background exploration task that hit its time limit after the card had already extracted its needed data; the lead ps check found no orphan at closeout.
