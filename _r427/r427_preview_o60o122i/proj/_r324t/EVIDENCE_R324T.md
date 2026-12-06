# R324T Static Main Attack Evidence

Round: R323 (R324T sub-round), date 2026-12-05.
Question A: do the nine R323S alias-present store/indirect pairs represent a genuine register-renaming dispatch path?
Question B: for the 23 reachable target-return pairs in the 0x7c91d0 window, do shortest concrete paths require taken conditional edges?

## Verdicts
A: H2, zero genuine register-to-register store_base to indirect_base aliases before the indirect site.
B: H1, seven of 23 reachable pairs have a hop-shortest path with zero taken conditional edges.

## Card A exact operand-direction dataflow
- Nine alias-present pairs from R323S card B recomputed with Capstone decode of PE bytes.
- Alias 0x005c0651 bytes 89542410 mov dword ptr [esp + 0x10], edx is a memory store, not esp to edx.
- Alias 0x005c0666 and 0x005c079e bytes 8bfa mov edi, edx are wrong-direction reg moves for store_base esp and indirect_base edx.
- Alias 0x005c1677 bytes 8b34a8 mov esi, dword ptr [eax + ebp*4] is a memory load, not esi to eax.
- Aggregate genuine count 0; incidental memory operand count 9; wrong-direction count 0.
- R323S alias observation is therefore incidental same-body co-occurrence, not a construction-to-dispatch register-renaming path.

## Card B shortest concrete paths
- Decoded window 0x7c91d0 to 0x7c92d0: 112 rows, 3 rets at 0x7c9229, 0x7c9258, 0x7c92cd.
- 17 post-first-ret jump rows, 13 distinct targets, graph 112 nodes and 132 edges (24 TAKEN_COND, 104 FALLTHROUGH, 4 UNCOND_TAKEN).
- 26 target-return pairs tested, 23 reachable: matches R323S consistency check.
- Seven reachable pairs with zero taken conditional edges on a hop-shortest path:
  0x7c9232 to 0x7c9258 (17 hops); 0x7c9244 to 0x7c9258 (11); 0x7c924b to 0x7c9258 (8);
  0x7c92b7 to 0x7c92cd (11); 0x7c92b9 to 0x7c92cd (10); 0x7c92c1 to 0x7c92cd (6); 0x7c92c6 to 0x7c92cd (4).
- These seven paths use only fall-through and unconditional edges; the other 16 pairs require at least one taken conditional edge.

## Provenance and rule-D
- Free HY4 executor tasks 1983 (17 turns, 2.75 min) and 1984 (21 turns, 2.32 min), both requested 80 turns, no OVERTIME.
- Lead independent script _r324t/lead_verify.py uses Capstone decode of PE bytes, different from executor TSV-operand method.
- Lead recomputation matched all key digits: A genuine 0; B 112/17/13/132/26/23/7.
- Executor controls 4/4 PASS each. All artifacts LF only, CR 0, backtick 0.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Artifact sha256: cardA/evidence.py b0aefd2b258677b54664b2bb51e0c582fff85fa2683160e0c95135235926f3da;
  cardA/result.txt 753f291426e48052d18bbcb38190b8bd170a0cee9f4d6cc2964a902db6b49d75;
  cardB/evidence.py c5c87070929d851954deee427ab5cf598814509c771ccd38c55e307f708614c3;
  cardB/result.txt 5ae698589302dc20faa3f1e897fbc3fe7ed85bddace4d6ee405cdc60b5a070cd.

## Scope limits
Static decoded-byte evidence only. No gamemd.exe launch, no runtime execution, no object identity, no dynamic field semantics, no whole-text detail disassembly, no gate or FACT_INDEX edit.
