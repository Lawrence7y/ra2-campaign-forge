# S305-R37-A SUMMARY (executor hy4, Card A)

## VERDICT: H2

All five outgoing targets of generic helper 0x7c970c are generic runtime helpers. None is an allocator or vtable writer. The 0x7c970c chain is not a construction path by this evidence.

## Exact counts from result.txt

- PE section table and image base 0x400000 confirmed; 32-byte anchors read for all five targets.
- Strict bodies: 0x7cbec1 4 rows / 9 bytes / ret at 0x7cbec9; 0x7cbeca 4 / 9 / ret at 0x7cbed2; 0x7d107d 27 / 69 / ret at 0x7d10c1; 0x7d0f45 125 / 27 / jmp at 0x7d0f5b.
- For each of the five targets: allocator-signature calls 0, vtable literal writes 0, offset 0x5518 touches 0. 0x7d107d has 1 IAT pointer call but 0 allocator API calls.
- Fake targets 0x7cbec2, 0x7d107e and 0x7d0f46 have 0 exact E8/E9 in-edges.
- Known edge 0x7c970c to 0x7d107d present with count 2; all four distinct target entries decode in TSV.
- Result body sha256 2553655f1f381d9689a36505f03ca48f2240868d8bb98acac2ac7e644662728d; 242 lines; CR 0; backticks 0.
- Hashes: PE 73201cc0..., TSV 3677ef4c..., symbols 4446f4f6... all match the card.

## Turn count

Requested budget 80; actual executor turns to be confirmed by wait_subagents output. Stale earlier S303 summary at this path was replaced because it did not match this card.

## Artifacts

_r300/cardA/evidence.py, _r300/cardA/result.txt, _r300/cardA/SUMMARY_A.md. No gamemd launch, no whole-text detail disassembly, no runtime claim.
