# S355 R355 Card A Summary

VERDICT H2

## Question and result

Question: are the true little-endian 4-byte and 8-byte values read from PE memory at 0x7ca1e8, 0x7ca1f0, 0x7ca1fc and 0x7ca210 executable in-section candidates that enter the release family 0x7cf7e8, 0x7c93e8, 0x7cd9f5 or 0x7cda56?

Result: no. All true candidate values are non-address byte patterns from a jump-table/data region. None is an executable in-section address. None has an exact corpus row. None is a member of the release family. The static evidence supports H2, internal-only/non-address data with zero release-family hits. H1 is false because there is no in-section candidate with a release-family exact row. H3 is false because the PE bytes, corpus rows and fake controls decide the question statically.

R354's reported 0x68a value does not equal any true 4-byte or 8-byte candidate and has no exact corpus row. It is a defective cross-byte reading of only two instruction bytes.

## Hashes and inputs

TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV expected hash match: true
TSV physical lines: 1392706
TSV expected lines: 1392706
TSV line count match: true
TSV parse failures: 0

PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE expected hash match: true
Image base: 0x400000, expected match true
Size of image: 0x796000
Sections: .text 0x401000 exec; .rdata 0x7e1000 noexec; .data 0x812000 noexec; .rsrc 0xb7a000 noexec; .detour 0xb93000 noexec.

## Exact PE byte window

PE raw bytes from 0x7ca1d0 through 0x7ca220, in 16-byte rows:

0x7ca1d0 2495d8a17c008bffe8a17c00f0a17c00
0x7ca1e0 fca17c0010a27c008b45085e5fc9c390
0x7ca1f0 8a0688078b45085e5fc9c3908a068807
0x7ca200 8a46018847018b45085e5fc9c38d4900
0x7ca210 8a0688078a46018847018a4602884702
0x7ca220 8b45085e5fc9c3908d7431fc8d7c39fc

At every address that begins a corpus instruction row, the first PE byte equals the first byte of that TSV row. Count: 34/34. Mismatches: 0. Addresses inside multi-byte instructions have no separate TSV row and are marked ABSENT in result.txt; this is the expected corpus format, not a byte disagreement.

## True 4-byte and 8-byte candidates

All values are read as little-endian integers from consecutive PE raw bytes at each flagged address. Candidates are not derived from instruction operands.

Address 0x7ca1e8:
raw4 8b45085e; value4 1577600395 / 0x5e08458b; in-exec false; corpus row false; release false.
raw8 8b45085e5fc9c390; value8 10431402573356877195 / 0x90c3c95f5e08458b; in-exec false; corpus row false; release false.

Address 0x7ca1f0:
raw4 8a068807; value4 126355082 / 0x788068a; in-exec false; corpus row false; release false.
raw8 8a0688078b45085e; value8 6775742102808037002 / 0x5e08458b0788068a; in-exec false; corpus row false; release false.

Address 0x7ca1fc:
raw4 8a068807; value4 126355082 / 0x788068a; in-exec false; corpus row false; release false.
raw8 8a0688078a460188; value8 9800191822780696202 / 0x8801468a0788068a; in-exec false; corpus row false; release false.

Address 0x7ca210:
raw4 8a068807; value4 126355082 / 0x788068a; in-exec false; corpus row false; release false.
raw8 8a0688078a460188; value8 9800191822780696202 / 0x8801468a0788068a; in-exec false; corpus row false; release false.

Distinct candidate values: 0x5e08458b, 0x90c3c95f5e08458b, 0x788068a, 0x5e08458b0788068a, 0x8801468a0788068a.

## Release-family check

Release-family exact corpus rows exist:
0x7cf7e8 55 push ebp
0x7c93e8 56 push esi
0x7cd9f5 55 push ebp
0x7cda56 55 push ebp

Candidate membership in the release family: 0. No true 4-byte or 8-byte candidate equals any release-family address.

## E8 calls and body references

E8 call rows targeting any in-section candidate: ZERO. Count 0. There are no in-section candidates.

JMP or CALL rows in the 0x7ca090 body referencing a flagged address: one row.
0x7ca0e4 ff248de8a17c00 jmp dword ptr [ecx*4 + 0x7ca1e8]
Count 1. This is a static corpus row only; no claim is made that the branch is taken.

## Controls

Positive and negative controls:
0x7ca1e9 raw4 45085e5f value 0x5f5e0845, exact corpus row false, PASS.
0x7ca1f1 raw4 0688078b value 0x8b078806, exact corpus row false, PASS.
0x7ca1fd raw4 0688078a value 0x8a078806, exact corpus row false, PASS.
0x7ca211 raw4 0688078a value 0x8a078806, exact corpus row false, PASS.
Fake-candidate plus-one controls: count 0, because no in-section candidate exists; these controls are inapplicable and were not fabricated.
Fake control pass count: 4/4.

Overall controls: PASS. Hash match true, line count match true, parse failures zero true, row-start PE/TSV byte agreement true, fake controls pass true, section found true.

## Reproducibility and budget

Command: python3 /home/t628/projects/ra2-campaign-forge/_r355/cardA/evidence.py
The script performs one bounded streaming pass over the TSV and one bounded PE parse. It writes result.txt once.

Requested turn count: 80. Actual assistant turns used for this card: 8 (probe, design, write, first run, two correction passes, final verification, summary). Exact count is based on this session's visible tool-turn sequence; no runtime claim is implied.
