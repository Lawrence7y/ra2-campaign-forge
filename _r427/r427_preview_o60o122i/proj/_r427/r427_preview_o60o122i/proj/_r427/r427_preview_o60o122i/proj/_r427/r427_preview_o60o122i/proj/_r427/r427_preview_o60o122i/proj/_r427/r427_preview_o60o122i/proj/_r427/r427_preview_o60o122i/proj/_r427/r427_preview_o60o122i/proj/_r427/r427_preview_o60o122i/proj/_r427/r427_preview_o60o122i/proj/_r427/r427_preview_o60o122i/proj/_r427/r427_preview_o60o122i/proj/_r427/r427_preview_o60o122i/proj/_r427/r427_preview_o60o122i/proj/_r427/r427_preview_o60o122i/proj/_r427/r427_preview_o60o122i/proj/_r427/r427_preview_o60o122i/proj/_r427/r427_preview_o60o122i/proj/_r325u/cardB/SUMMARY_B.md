R325U CARD B SUMMARY

VERDICT: H1

QUESTION: Do the eight vtables have static write anchors outside 0x5c0000 through 0x5c2000?

CONCLUSION: H1 is selected. At least one exact operand-token hit outside the constructor range is a genuine static store writing the vtable address as the final immediate source operand of a mov into memory or a register. The outside genuine store count is 160. This is a static-store classification only. It makes no runtime, object-identity, or constructor-semantics claim.

EXACT HITS AND RANGE CLASSIFICATION

- vtable 0x7e1afc: total 54, inside 1, outside 53
- vtable 0x7e1b04: total 45, inside 1, outside 44
- vtable 0x7e4e78: total 26, inside 2, outside 24
- vtable 0x7ea5f4: total 32, inside 1, outside 31
- vtable 0x7ee184: total 3, inside 3, outside 0
- vtable 0x7ee258: total 2, inside 2, outside 0
- vtable 0x7ee370: total 3, inside 1, outside 2
- vtable 0x7ee390: total 7, inside 1, outside 6
- negative control 0x7eafd: total 0, inside 0, outside 0

GENUINE OUTSIDE STORES

- Total: 160
- Classification rule: mnemonic is mov, final immediate source operand equals the vtable address, destination is memory or register.
- All 160 classifications are in result.txt under OUTSIDE_CLASS and OUTSIDE_GENUINE_STORE.
- Per-vtable genuine outside-store tallies are in result.txt; six vtables have outside hits, two have none.

RAW REL32 E8 AND E9 IN-EDGE CENSUS

- Each of the eight vtables has total 0 raw-rel32 E8 or E9 in-edges over the full corpus.
- Negative control 0x7eafd also has total 0.
- This agrees with R323S and is independent of the store classification.

PE BYTE ANCHORS

- A 16-byte anchor was printed for every distinct outside hit address and for each of the eight vtable addresses.
- PE_ANCHOR rows: 168.
- Every .text hit address satisfies VA minus 0x400000 equals the file offset.
- Every hit address has a TSV instruction byte prefix equal to the raw PE byte prefix.
- Representative outside anchors:
  - 0x40dfe9: .text, raw file offset 0xdfe9, VA minus image base 0xdfe9
  - 0x40dffd: .text, raw file offset 0xdffd, VA minus image base 0xdffd
  - 0x40e3e6: .text, raw file offset 0xe3e6, VA minus image base 0xe3e6
  - 0x477a5a: .text, raw file offset 0x77a5a, VA minus image base 0x77a5a
  - 0x4f1c16: .text, raw file offset 0xf1c16, VA minus image base 0xf1c16
- Representative vtable anchors:
  - 0x7e1afc: .text, raw file offset 0x3e1afc, 16 bytes fc1a7e00b8570000b85b0000b85f0000
  - 0x7e1b04: .text, raw file offset 0x3e1b04, 16 bytes 041b7e00b85b0000b85f0000b8630000
  - 0x7e4e78: .text, raw file offset 0x3e4e78, 16 bytes 784e7e0060a0000008a0000010a10000
  - 0x7ea5f4: .text, raw file offset 0x3ea5f4, 16 bytes f4a57e0050c1000050c9000050d10000
  - 0x7ee184: .text, raw file offset 0x3ee184, 16 bytes 84e17e00240100001c01000014010000
  - 0x7ee258: .text, raw file offset 0x3ee258, 16 bytes 58e27e0004020000000200000c020000
  - 0x7ee370: .text, raw file offset 0x3ee370, 16 bytes 70e37e0000e5000000e7000000e90000
  - 0x7ee390: .text, raw file offset 0x3ee390, 16 bytes 90e37e0000e5000000e9000000f10000

SYMBOLS JSON CROSS-CHECK

- All eight vtables have exactly one class match.
- The class names and vfunc_count values are printed in result.txt under SYMBOL_MATCH.

CONTROLS AND HASHES

- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Symbols SHA256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- evidence.py SHA256: 28420dbc0e660551047740653586f2bce4f86dbfe0ad4c47fa90afd674e6402a
- result.txt SHA256: 45d61be6dad87d1c15c098370c131c860cbd71718d8d8e2d3ddca2464a763639
- Corpus rows: 1392706
- Ret rows: 31057
- Distinct eight vtables: True
- All eight vtables appear in TSV: True
- Negative control zero hits and edges: True
- All hit PE byte prefixes match: True
- result.txt CR bytes: 0
- result.txt backtick bytes: 0
- evidence.py CR bytes: 0
- evidence.py backtick bytes: 0
- SUMMARY_B.md CR bytes: 0
- SUMMARY_B.md backtick bytes: 0

REQUESTED VERSUS ACTUAL TURN COUNT

- Requested budget: 80 turns.
- Actual assistant work turns through final evidence regeneration and summary: 14.
- The final report adds one assistant turn, so the total including the final report is 15.
- Tool calls inside a turn are not counted separately.
