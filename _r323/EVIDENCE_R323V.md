# R323V evidence: indirect incoming edges and parent-slot write sequence

Question A: can the decoded corpus bound any indirect call or jmp incoming edge to the constructor peers 0x665fe8 and 0x66607d, and can such an edge split the two peers? Verdict H3: zero decoded operand references outside self rows, zero direct E8 callers, zero statically resolvable indirect sites, zero raw LE32 peer literals and zero symbols VA matches, so no incoming route is bounded and the peers cannot be split.

Question B: do the 55 writes of immediate 0x7e4dd8 inside strict parent ret body 0x665647..0x667a26 form a small fixed displacement set with recurring target slots? Verdict H2: all 55 decode as C7 dword stores (54 mod=10 disp32 and one mod=01 disp8 at 0x666388), but there are 55 distinct effective displacements and each of 0x6cc and 0x734 occurs once; constructor-to-slot adjacency is clean for both peers, but the fixed-small-set hypothesis is false.

Lead rule-D recomputation: _r323/lead/ruleD_recompute_v.py and ruleD_recompute_v.json, 32 of 32 checks PASS. Exact quantities:
- insn.tsv rows 1392706 and all three corpus hashes match expected values.
- Decoded direct E8 callers: 0 for 0x665fe8, 0 for 0x66607d; operand references outside self rows: 0 each; raw LE32 literals in instruction bytes: 0 each; symbols VA matches: 0.
- Register-indirect call or jmp rows corpus-wide: 27347, split 26531 calls and 816 jmps. One rep-prefixed call at 0x556519 with bytes f3ff9090909090 is counted as indirect; lead initially omitted it and corrected the classification. Zero indirect sites statically name either peer.
- Strict parent ret body 0x665647..0x667a26 has 1628 rows, 2 ret rows, 53 direct E8 calls to 0x477be0, 2 decoded mov stores to 0x6cc or 0x734, and 55 decoded writes of immediate 0x7e4dd8.
- The two target writes are adjacent in address order at positions 11 and 12 of 55, with unique displacements 0x6cc and 0x734. Slot store 0x665ff9 bytes c786cc060000d84d7e00 and slot store 0x66608e bytes c78634070000d84d7e00 share opcode C7, modrm 86 and imm32 0x7e4dd8, differing only in disp32.
- Constructor-to-slot adjacency: 0x665fe8 to 0x665ff9 and 0x66607d to 0x66608e each have zero intervening 0x477be0 calls, zero ESI reassignments and zero intervening ret rows; 12 bytes from call end to slot start in both cases.
- PE anchors at all four addresses decode from RVA with ImageBase 0x400000 and .text RawPointer 0x1000; each 64-byte anchor prefix matches the TSV row.

Free HY4 accounting: executor task 2016 requested 80 turns, reported 18 framework turns and about 14 self-reported turns, 3.00 min, verdict H3, no OVERTIME. Executor task 2017 requested 80 turns, reported 33 framework turns and 18 self-reported turns, 4.20 min, verdict H2, no OVERTIME. Auditor task 2018 requested 80 turns, reported 1 framework turn, 13.22 min, verdict Claim A AGREE and Claim B AGREE, with explicit OVERTIME against the 8 min budget. Auditor numbers were not adopted directly; lead recomputation produced 32/32 PASS after correcting three local classification errors (rel32 endianness, lea-versus-mov slot filter and rep-prefixed indirect call).

Controls: no gamemd.exe launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, no dynamic inference. Fake addresses 0x665fe9 and 0x66607e absent; all output files LF only with zero CR and zero backticks. No orphan forensic process from this round.
