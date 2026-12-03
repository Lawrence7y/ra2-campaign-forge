# R295 round17 evidence: dispatch reachability of callerless first-slot entries and shared-constructor status of cross-type bodies

## Questions and discriminators

Q-A: the 22 callerless out-of-line vt pointer-store bodies from round16 have semantic entries that are stored slot values at offset 0 of strict 23 COL vt tables. Are any of those entries reachable through a static register-indirect call site whose base register carries a stack-slot vt-pointer store of the exact same table base? H1 requires a complete three-instruction chain: immediate store of the owner table base to a stack slot, load of that same stack slot into the call base register, and a register-indirect call with displacement 0. H2 holds if the entries are only slot-value coincidences with no complete static chain.

Q-B: the 17 caller bodies with at least two RTTI element types — are they genuine shared constructors initializing one this object with multiple vt pointers, or code-sharing/coincidence? H1 requires two different RTTI-typed stores to the same this-relative offset inside one store function body reached from that caller. H2 holds if the multiple types belong to different member offsets, different store bodies, or separate subconstructor calls.

## Inputs

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1,392,706 lines
- No gamemd.exe launch, no whole-text capstone detail mode, no invariant or FACT_INDEX or gate edits, no orphan processes.

## Rebuilt strict predicate

From raw PE bytes and the corpus, independently rebuilt: 23 strict COL tables with RTTI names, 161 slot address entries t+0..t+24, 121 distinct slot value entries, intersection of slot addresses and slot values zero, 89 out-of-line stores over 55 ret-bounded bodies, 48 callerless stores over 32 bodies, 41 caller-having stores over 37 caller bodies, 22 callerless first-slot entries, 17 cross-type caller bodies, maximum distinct RTTI names 7. Fake table 0x7eeb00 fails RTTI.

## Result A: H2, zero fully qualified dispatch chains

Free exec #1480 hy4flash-free, 31 turns, 405 s, no OVERTIME, delivered A. Evidence in _r295/round17/cardA/evidence_a.py (sha256 1951cd0ca4595aaf49018a9ce41a580caa35cd03be9aa16563be6f36ce6106ab), result_a.txt (9c8c1d7e4805c920718e8644d283b331e393a7140bb5426913be8c74184d4240), SUMMARY_A.md (66705557885ae4e9d9f4e67beb83a5315648ca219a8aaa3cd62237caa02b436f).

The script enumerated 4,307 register-indirect calls with displacement 0..24, restricted candidates to displacement 0 because the 22 entries occur only at slot 0 of their owner tables and at no nonzero strict slot, then searched each ret/int3-bounded call window for the exact stack-slot chain. Fully qualified chains: 0. MAIN_VERDICT=H2. All 22 entries and their candidate call sites are printed with address, bytes, base register, offset and function boundary in result_a.txt. Positive control: real store 0x5cbd8d c70638e97e00 writes 0x7ee938 into esi-relative field and is recovered. Negative control: fake 0x7eeb00 gives zero entries and zero chains. Synthetic control c7042438e97e008b0c24ff11 decodes as stack write, same-slot load and indirect call and recovers exactly one chain. Card A checks 18 PASS / 0 FAIL; cited-byte PE self-check 17,997 / 17,997 with zero mismatch.

## Result B: H1, 10 same-this and 7 different-this cross-type bodies

Free exec #1481 hy4flash-free, 40 turns, 690 s, OVERTIME note 11.5 min versus 8 min budget, delivered B. Evidence in _r295/round17/cardB/evidence_b.py (447ca9be2c3bc66939b81746d9d506e4cc1d25de5b8a7087902fab48c289c814), result_b.txt (6a298f34838886f1f1233d2d2a6d09447a3fc8712c8151520ff01d6401905807), SUMMARY_B.md (1f2ebda6e73c55563c34efcdad91ff9c52aaf93a76dc4fe13cc42aa5bcd46ae3).

Within the 17 cross-type caller bodies, 10 have two different RTTI-typed vt stores at the same this-relative offset inside one store function body; 7 have the types only at different member offsets or in separate store bodies; 0 indeterminate. VERDICT=H1. Examples: store body 0x5cc760 has mov [esi],0x7ee8e8 (.?AVMSAnim@@) and mov [esi],0x7ee988 (.?AVMSBinkAnim@@), both from 0x5cc768 8bf1 mov esi,ecx; store body 0x5ce632 has [esi]=0x7ee8e8 and [esi]=0x7eea2c from 0x5ce649 8bf1. The largest distinct-name caller body 0x5add10 has 7 names but is different-this. Positive control 0x5cbd8d is classified same-this with this source 0x5cbd26 8bf1. Negative control 0x7eeb00 gives zero RTTI mappings. Synthetic same-this two-store case classifies H1. Card B checks 17 PASS / 0 FAIL; cited-byte PE consistency 58 / 58.

## Lead rule-D independent recompute

Lead wrote _r295/round17/lead/lead_base.py and lead_recompute.py with a separate implementation from raw PE and TSV. Base predicate recompute: 31 PASS / 0 FAIL. New verdict recompute in lead_recompute.py (sha256 13d3813cb3ce9635cdb5b20632afc5f0750495faba9eaeec8e846ad0a50a3eeb), output lead_recompute.txt (56f1d1b59882184e8e4550cea672c2e24533ee3938c3e9fbf4a2beb8cef05042): 24 PASS / 0 FAIL. It independently recovered CARD_A_H2_ZERO, CARD_B_H1, CARD_B_10_7_0, MAX_NAMES_7, B_POS_5CBD8D, B_NEG_FAKE and all positive/negative/synthetic controls. During development three lead-script implementation mismatches were found and corrected: an undefined dead loop, an absolute-operand classification error, and passing a bare register instead of the full destination operand to the memory parser; none changed the card verdicts after correction.

## Audit outcome

DeepSeek audit #1482, same-card retry #1483, both role=audit model work/cn:deepseek-v4.1-flash. Both exhausted 50 turns at 51 turns and failed with error_max_turns, with OVERTIME notes 17.58 min and 9.57 min versus 8 min budget. Neither produced _r295/round17/audit/AUDIT.md. No audit conclusion was adopted. The lead rule-D recompute above is the authoritative cross-check for this round, together with the two families of free-exec evidence.

## Boundaries

Card A H2 is limited to the exact-immediate and same-function stack-slot chain definition stated in Q-A. It does not exclude runtime-computed pointers or cross-function dataflow. Card B H1 is a static this-pointer dataflow classification, not proof of runtime object identity, type construction order, or virtual dispatch targets. No FACT_INDEX or gate changes. No dynamic work. All numbers were measured before being written.
