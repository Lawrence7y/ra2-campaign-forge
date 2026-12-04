# R317 Card C Summary - game-side callers of A tail 0x7c8e17 and immediate 0x140

## Verdict: H1

All three push 0x140 sites belong to one strict ret-delimited enclosing body (0x595cd3..0x595fa6, 257 instructions, byte span [0x595cd3,0x595fa7)) with one function entry at 0x595ce0. 0x140 is a repeated fixed-size allocation for one object type along one coherent call path, not a coincidental size across unrelated operations.

## Evidence

- Provenance: PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (1392706 rows); symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688; PE image base 0x400000, entrypoint 0x7cd80f.
- Three push sites: 0x595d04, 0x595d78, 0x595ddb all decode as bytes 6840010000, mnemonic push, operand 0x140. PE tiny reads confirm identical raw bytes at all three addresses.
- Each push is followed immediately (0 or 1 intervening stack-setup instruction) by a direct E8 call to A tail 0x7c8e17: 0x595d11 (e801312300), 0x595d7d (e895302300), 0x595de0 (e832302300). All three resolved targets are 0x7c8e17. All rows between push and call are stack/register setup (mov dword ptr [esp+0x2c],0 at 0x595d09 for the first; none for the other two).
- Strict ret-delimited bodies: nearest preceding ret 0x595cd2 and nearest following ret 0x595fa7 for all three sites. Body start 0x595cd3, end 0x595fa7, 257 instructions, byte span [0x595cd3,0x595fa7), identical and fully overlapping for all three sites. Function entry 0x595ce0 has exactly one direct E8 caller: 0x596274 (e867faffff).
- A tail 0x7c8e17: exact-token census 2832 occurrences, all call; E8/E9 resolved xrefs 2832; zero non-call token uses.
- Negative controls: fake target 0x7c8e18 has zero exact-token and zero E8/E9 call xrefs; fake target 0x7c8e16 likewise zero; neighbor address 0x595d05 is not an instruction boundary in the TSV and its PE bytes do not decode as push 0x140.
- Push immediates in the same enclosing body: 0 (0x595ce7, 0x595ce9, 0x595d54, 0x595dbb), 0x82bb0c (0x595d1c), and 0x140 at exactly 0x595d04, 0x595d78, 0x595ddb. 0x140 is the only repeated non-zero immediate in this body, occurring three times.

## Controls

- POS-C1: three push 0x140 bytes 6840010000 at stated addresses - PASS
- POS-C2: each followed by direct call 0x7c8e17 - PASS
- NEG-C1: fake targets 0x7c8e18 and 0x7c8e16 have zero direct call xrefs - PASS
- NEG-C2: 0x595d05 does not decode as push 0x140 - PASS

## Files

- evidence.py: one streaming TSV pass plus bounded PE reads, regenerates result.txt deterministically.
- result.txt: 3086 lines, LF only, zero CR, all numbers measured.

Turn count: requested 80, actual 12 (including inspection, script authoring, three fix iterations, and summary).
