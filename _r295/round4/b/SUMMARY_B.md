# R295 Round4 Card B Summary

## Verdict: H1

The repeated triple body registers six mode names in strictly descending address order, and the six vtable slots correspond one to one in the same order.

## Evidence

### B1 Integrity
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match)
- Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match)
- Corpus lines: 1392706 (match)

### B2 Label push literals (window 0x5d7ce0..0x5d7e49)
Six pushes, strictly descending:

| VA | literal | string (B4) |
|---|---|---|
| 0x5d7d3c | 0x830c00 | Battle |
| 0x5d7d74 | 0x830bf4 | ManBattle |
| 0x5d7da0 | 0x830bec | Siege |
| 0x5d7dcc | 0x830be4 | Unholy |
| 0x5d7df8 | 0x830bd8 | FreeForAll |
| 0x5d7e24 | 0x830bcc | Cooperative |

Deltas between consecutive literals: 0xc, 0x8, 0x8, 0xc, 0xc. Strict descending confirmed.

### B3 Vtable mov stores
Six stores, strictly descending immediates:

| VA | offset | immediate |
|---|---|---|
| 0x5d7d45 | 0x10 | 0x7eeebc |
| 0x5d7d6c | 0x10 | 0x7eeeb0 |
| 0x5d7d98 | 0x14 | 0x7eeea4 |
| 0x5d7dc4 | 0x18 | 0x7eee98 |
| 0x5d7df0 | 0x1c | 0x7eee8c |
| 0x5d7e1c | 0x20 | 0x7eee80 |

Deltas: 0xc, 0xc, 0xc, 0xc, 0xc. Strict descending confirmed.

Positional correspondence: the Nth descending label literal pairs with the Nth descending vtable store.

### B4 String mapping
All six label literals point to the start of a NUL-terminated string (ptr_offset=0, no interior pointers). Strings: Battle, ManBattle, Siege, Unholy, FreeForAll, Cooperative.

### B5 Vtable dword sets
First dwords (sorted ascending): 0x5d7ff0, 0x5d8010, 0x5d8030, 0x5d8050, 0x5d8070, 0x5d8090 — six distinct.
Second dwords (sorted ascending): 0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0 — six distinct.

### B6 E8 call counts
Each of 0x7b4630, 0x5d7590, 0x7b46f0 has exactly six E8 call sites inside the window. VA triples:
- 0x7b4630: 0x5d7d4d, 0x5d7d79, 0x5d7da5, 0x5d7dd1, 0x5d7dfd, 0x5d7e29
- 0x5d7590: 0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36
- 0x7b46f0: 0x5d7d63, 0x5d7d8f, 0x5d7dbb, 0x5d7de7, 0x5d7e13, 0x5d7e3f

### B7 Assertions and controls
Positive assertions (5): six_push_literals_strict_descending, six_vtable_stores_strict_descending, vtable_first_and_second_dword_sets_distinct, three_call_targets_each_exactly_six, label_vtable_count_equal_six.

Negative controls (3): fabricated literal 0x12345678 has no PE mapping; fabricated vtable 0x7eeec0 has zero window mov stores; fabricated call target 0x5d7591 has zero E8 edges corpus-wide.

## Hashes
- cardB.py sha256: c6a76fc37b758539250d59272d24fa17b512272e8f70c1f6f44befa799e9e6c2
- cardB.txt sha256 (full file): ddd012962ac891ed662be58de5de9ca9f7d273de048e682df3b84a44ce8922b8
- SHA256_STDOUT (evidence body): bf2369fae35aa26a9893cdac1f20730b7fe4454ed0167796ab891536193672ef

DONE
