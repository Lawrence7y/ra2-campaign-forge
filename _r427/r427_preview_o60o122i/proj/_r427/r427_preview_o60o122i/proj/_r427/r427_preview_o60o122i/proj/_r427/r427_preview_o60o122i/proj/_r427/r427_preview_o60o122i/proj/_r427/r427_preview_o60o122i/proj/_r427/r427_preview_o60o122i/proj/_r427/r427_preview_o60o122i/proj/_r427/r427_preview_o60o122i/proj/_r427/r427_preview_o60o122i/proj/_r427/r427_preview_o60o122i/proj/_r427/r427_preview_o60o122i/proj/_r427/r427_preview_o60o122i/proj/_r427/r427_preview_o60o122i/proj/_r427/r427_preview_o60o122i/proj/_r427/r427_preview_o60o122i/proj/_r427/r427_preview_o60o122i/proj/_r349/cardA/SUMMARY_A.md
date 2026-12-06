# S349 R349 Card A - SUMMARY

## Verdict: H1 (with one qualification)

H1 is the only hypothesis consistent with the emitted output. The producer path,
the round-up-to-16 size expression, the HeapAlloc import, the callback body and
the global reader/writer sets are all statically resolved. The single qualification
is that HeapAlloc is called with exactly 3 contiguous cdecl pushes, not 4: there is
no "extra argument 0" in the push chain immediately before 0x7c94b3. No runtime
claim is made.

H2 is refuted: all indirect IAT calls resolve, all four bodies are distinct and
ret-bounded, and the HeapAlloc slot is fully resolved. H3 is refuted: the import
is KERNEL32.dll!HeapAlloc and the globals have no unexpected writer or pointer
in the corpus (0xb782c8 has exactly one writer at 0x7d06d2, and zero absolute/RVA
dword pointers to the callback entry).

## Hashes and controls

- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match true.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match true.
- TSV physical lines 1392706, parsed rows 1392706, parse failures 0, expected row count match true.
- PE image base 0x400000; sections .text 0x401000 vs 0x3df38d raw 0x1000/0x3e0000,
  .rdata 0x7e1000 vs 0x30074 raw 0x3e1000/0x31000,
  .data 0x812000 vs 0x367be4 raw 0x412000/0x6c000,
  .rsrc 0xb7a000 vs 0x18128 raw 0x47e000/0x19000,
  .detour 0xb93000 vs 0x2718 raw 0x497000/0x3000.
- PE/TSV byte agreement at all four body entries, all four final rets and the
  HeapAlloc call: all true (first byte of each TSV raw-bytes field equals PE byte).
- Fake-target controls one byte after each real target: E8=0, direct_jump=0,
  dword_ptr=0 for all five probes. Positive controls all true.

## Exact body ranges and row counts

- 0x7c9430: nearest preceding ret 0x7c942f, final ret 0x7c9441, row count 6.
- 0x7c9442: nearest preceding ret 0x7c9441, final ret 0x7c946d, row count 16.
- 0x7c946e: nearest preceding ret 0x7c946d, final ret 0x7c94bb, row count 30.
- 0x7d06e8: nearest preceding ret 0x7d06e7, first ret 0x7d06ff, row count 11;
  full ret-bounded function extent 0x7d06e8..0x7d0702, row count 13, two rets
  (0x7d06ff and 0x7d0702). All four bodies are distinct and non-overlapping.

## IAT resolution

- 0x7c9430: 0 indirect IAT calls (call 0x7c9442 direct at 0x7c943a).
- 0x7c9442: 0 indirect IAT calls (calls to 0x7c946e and 0x7d06e8 direct).
- 0x7c946e: one indirect IAT call at 0x7c94b3, bytes ff1578127e00, slot 0x7e1278,
  KERNEL32.dll HeapAlloc, hint 409. Other calls are direct (0x7cd9f5, 0x7cfb13,
  0x7cda56).
- 0x7d06e8: no IAT calls; one register-indirect call at 0x7d06f5 (ffd0, call eax),
  i.e. the callback pointer loaded from 0xb782c8 is invoked indirectly.
- Adjacent body 0x7c9417 contains a sibling indirect call at 0x7c9428 via slot
  0x7e127c, KERNEL32.dll HeapFree, hint 415 -- not the producer path.

## Push argument reconstruction at 0x7c94b3

Contiguous push rows immediately before the HeapAlloc call (walking backward
until a non-push instruction), exactly 3:

- 0x7c94ad ff359c8bb700 push dword ptr [0xb78b9c]
- 0x7c94ab 6a00 push 0
- 0x7c94aa 56 push esi

Preceding alignment and size rows:

- 0x7c946f 8b742408 mov esi, dword ptr [esp + 8]
- 0x7c94a1 6a01 push 1 / 0x7c94a3 5e pop esi (small-size clamp to 1)
- 0x7c94a4 83c60f add esi, 0xf
- 0x7c94a7 83e6f0 and esi, 0xfffffff0

cdecl reconstruction from emitted rows only: arg1 = handle dword ptr [0xb78b9c],
arg2 = flags 0, arg3 = size ESI rounded up to 16. There is no fourth push; the
card's "five pushes" wording is resolved by noting that earlier pushes at
0x7c9489 and 0x7c94a1 feed 0x7c948d and 0x7c94a3, not the HeapAlloc call.

## Global references

- 0xb78b9c: 17 total, 16 reads and exactly 1 write (handle writer at 0x7cf6ca,
  a39c8bb700, mov dword ptr [0xb78b9c], eax). Reads include 0x7c9422 and 0x7c94ad
  (the two HeapAlloc/HeapFree-family push sites).
- 0xb782c4: 3 total, all reads (0x7c9430 inside body 0x7c9430, and two cmp
  dword ptr [0xb782c4], 0 at 0x7d1059 and 0x7d33d5). No writer in corpus.
- 0xb782c8: 4 total, 3 reads (0x7d06ca, 0x7d06e2, 0x7d06e8) and 1 write
  (0x7d06d2, a3c882b700, mov dword ptr [0xb782c8], eax). The write is in the
  adjacent body 0x7d06ca..0x7d06e1, not inside 0x7d06e8.

## Callback entry edges

- E8 call edges targeting 0x7d06e8: 3, at 0x7c9461 (e882720000), 0x7d1063
  (e880f6ffff) and 0x7d33df (e804d3ffff).
- Direct jump edges (E9/EB) targeting 0x7d06e8: 0.
- Corpus dword pointer references to absolute VA 0x7d06e8 or RVA 0x3d06e8: 0.

## Requested vs actual turn count

Requested budget 80 turns. Actual tool turns used: 20. No gamemd.exe launch,
no whole-text detail disassembly, exactly one TSV streaming pass and one PE parse
pass in evidence.py. All output files are LF only with zero CR and zero backticks.
