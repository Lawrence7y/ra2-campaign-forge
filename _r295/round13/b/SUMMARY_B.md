# R295 round13 card B: constructor caller graph and shared helper separation

CALLGRAPH_VERDICT=H2

Role exec, family hy4, model work/cn:hy4flash-free. Static only: no gamemd.exe launch, no whole-text detail disassembly, no invariant-file writes, no backticks. All numbers measured in one run.

## Hypothesis mapping used in this card

The card names H1/H2/H3 without spelling them out; this is the mapping applied, taken from the Goal sentence. H1: the decoded immediate write sites are reached through a small set of shared helper functions, so a callee shared by two or more constructor bodies itself writes three or more distinct COL tables. H2: dedicated per-class or per-family constructors write the tables directly, with multiple distinct complete bodies that each contain three or more distinct table writes and each have real direct callers. H3: a real instruction-boundary direct call connects any constructor body or its direct callees to the eight round11 shared slot functions.

## Measurement

Canonical window 0x5cf8d7..0x5cf98e: 62 decoded instruction rows, 3 distinct COL table writes and 7 direct E8 calls (6 to 0x7b4620 and 1 to 0x7b66c0). Full call rows are in result_b.txt under CANON_WINDOW_CALLS.

Decoded C7 immediate writes into valid seven-slot tables in 0x7ee800..0x7eefdc: 142, covering 39 distinct tables; 23 of those tables lie in the core 0x7ee800..0x7eec00 range. Complete decoded bodies with three or more distinct table writes: 4. Distinct direct E8/E9 callees across those bodies: 24; 4 are shared by two or more bodies; 0 themselves write three or more tables. All 4 candidate bodies have real E8 call sites in the corpus and 0 appear as vtable slots. Corpus direct callers to all eight round11 shared slot functions summed: 0; constructor-body hits to round11: 0; direct-callee-body hits to round11: 0.

H1 is not supported: the 4 body-shared callees are 0x7b4620,0x7b46f0,0x7b6760,0x7c8b3d, all low-level CRT or string helpers; none writes three or more COL tables. H2 is supported: multiple dedicated complete constructors each write three or more distinct tables directly with C7 immediates and each has real direct callers. H3 is not supported: the eight round11 shared slot functions have zero corpus direct callers, and neither any constructor body nor any direct callee body calls them.

## Caller and callee table

Body is the complete decoded function range derived from corpus call targets and post-ret boundaries. Direct callers are corpus E8/E9 rows whose target equals the body start. Indirect slots are occurrences of the body start among the seven slots of a valid COL table.

| body start | body end | tables written | direct callers | caller addresses | indirect slots | class |
|---|---|---|---|---|---|---|
| 0x5cedd0 | 0x5cee55 | 3 | 2 | 0x5add27,0x5ade44 | 0 | DIRECT_CALL_SITES |
| 0x5cee60 | 0x5ceee3 | 3 | 3 | 0x5add7d,0x5ade9f,0x5ae5b1 | 0 | DIRECT_CALL_SITES |
| 0x5cf8e0 | 0x5d006c | 3 | 1 | 0x5cf007 | 0 | DIRECT_CALL_SITES |
| 0x5d0070 | 0x5d0188 | 3 | 1 | 0x5cf68e | 0 | DIRECT_CALL_SITES |

| callee target | refs | source bodies | writes 3plus tables in callee |
|---|---|---|---|
| 0x528c00 | 9 | 0x5cf8e0 | no |
| 0x5cf5f0 | 1 | 0x5cee60 | no |
| 0x5d0290 | 1 | 0x5cf8e0 | no |
| 0x734e60 | 1 | 0x5cf8e0 | no |
| 0x7b4620 | 11 | 0x5cedd0,0x5cf8e0 | no |
| 0x7b4630 | 16 | 0x5cf8e0 | no |
| 0x7b4690 | 1 | 0x5cf8e0 | no |
| 0x7b46f0 | 31 | 0x5cee60,0x5cf8e0,0x5d0070 | no |
| 0x7b48d0 | 5 | 0x5cf8e0 | no |
| 0x7b4940 | 6 | 0x5cf8e0 | no |
| 0x7b5340 | 1 | 0x5cedd0 | no |
| 0x7b5400 | 1 | 0x5cf8e0 | no |
| 0x7b54b0 | 5 | 0x5cf8e0 | no |
| 0x7b5f10 | 5 | 0x5cf8e0 | no |
| 0x7b6280 | 3 | 0x5cf8e0 | no |
| 0x7b6290 | 2 | 0x5cf8e0 | no |
| 0x7b63c0 | 1 | 0x5cf8e0 | no |
| 0x7b66c0 | 2 | 0x5cf8e0 | no |
| 0x7b6760 | 4 | 0x5cf8e0,0x5d0070 | no |
| 0x7b6880 | 2 | 0x5cf8e0 | no |
| 0x7b68e0 | 1 | 0x5cf8e0 | no |
| 0x7b7ed0 | 1 | 0x5cf8e0 | no |
| 0x7c8b3d | 8 | 0x5cee60,0x5d0070 | no |
| 0x7c8e17 | 2 | 0x5cf8e0 | no |

## Canonical window Q1

Canonical window 0x5cf8d7..0x5cf98e contains 62 decoded instruction rows and 7 direct E8 calls. The three canonical writes are 0x5cf94e, 0x5cf967 and 0x5cf987. All seven window calls are listed in result_b.txt under CANON_WINDOW_CALLS.

## Controls

Positive control: 0x5d0626 decodes to a direct E8 call to 0x7c8b3d in both the TSV and the raw PE bytes. Negative control: pseudo address 0x7eeb00 has col=0x5d14a0 in .text with signature 0x6c8b5553, is not a valid RTTI seven-slot table, has 0 decoded immediate writes and 0 operand hits. Static corpus absence of round11 direct calls is not a claim about runtime vtable-indirect invocation.

## Artifacts

- evidence_b.py: this script, one run, stdout captured to result_b.txt.
- result_b.txt: full stdout, LF only, ends with CONTROLS_OK then DONE.
- SUMMARY_B.md: this file.

