# R323AC Evidence - RTTI naming and CFG dominance

Date: 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference.

## Questions and verdicts

Q1: Can the 10-item 12-byte record facility at globals 0x87cba0/0x87cba4 be named from RTTI descriptors reachable from strict consumer bodies 0x7d482c/0x7d4975/0x7d58f0? Card A verdict H3: naming inconclusive. Across the three strict bodies (105/57/102 decoded rows) there are zero decoded vptr writes, zero RTTI-named hits, seven exact global refs and 84 address refs. symbols.json contains 4174 token-matched names and 1285 indirect named addresses, but none is bound by a strict-body decoded operand. PE proximity check yields zero type-descriptor string matches.

Q2: Does 0x66d547 mov esi,ecx dominate all three tail accesses 0x66fe06/0x66fe0c/0x66fe26 in the ret-bounded body 0x66d527..0x671e8b? Card B reported H2 because the body has three esi writes (0x66d547, 0x671e41 add esi,0x1800, 0x671e86 pop esi), so H1's uniqueness clause fails. Lead rule-D recomputation confirms the narrower fact: writer block dominates all three tail blocks in a 319-block ret fragment, all 319 blocks reachable, and the two later esi writes are at fragment indices 5047 and 5064 while tail accesses are at 2860/2861/2869. Thus static dominance holds; uniqueness does not. No indirect call or jmp exists in the fragment.

## Lead recomputation

- _r323/ac/lead/ruleD_recompute_ac2.py: 15/19 PASS; four initial FAILs were lead-script window/regex errors, corrected in the final scripts.
- _r323/ac/lead/ruleD_verify_ac.py: 19/19 PASS with card A's exact sequential strict-body method: body sizes 105/57/102, seven strict global refs, zero strict vptr writes, exact decoded rows at 0x66d547/0x66fe06/0x66fe0c/0x66fe26, PE dwords at 0x47cb90 = 8/0/3/7/0x78/0xa, all output files LF with zero backticks.
- CFG recomputation: fragment [0x66d52a,0x671e8a), 319 blocks, 538 edges, all reachable; writer block 0 dominates tail block 318 for all three tails.
- Auditor task 2045: 8/8 AGREE, AUDIT.md sha256 1579c4931a2f901a61f0e0b7604b26117b8a9c3cdf96de31c7b004b0a2a14a49, LF/zero backticks, 12 reported turns, no OVERTIME. Lead independently verified audit hash and hygiene.

## Dispatch record

- Task 2043, executor, magpie-anthropic/work/cn:hy4flash-free, requested 80 turns, wait 15 framework turns, 9.15 min, OVERTIME note against 8-min minimum, delivered _r323/ac/cardA/ with H3; summary says 13 actual turns.
- Task 2044, executor, same model, requested 80 turns, wait 10 turns, 3.77 min, no OVERTIME, delivered _r323/ac/cardB/ with H2.
- Task 2045, audit, same model, requested 50 turns, wait 20 framework turns, 3.68 min, no OVERTIME, delivered _r323/ac/audit/AUDIT.md with 8/8 AGREE; summary says 12 actual turns.

## Corpus

insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

## Discipline

Corpus PE raw bytes and decoded TSV only. No runner launch. No dynamic value. No gate or FACT_INDEX edit. No orphan forensic process.
