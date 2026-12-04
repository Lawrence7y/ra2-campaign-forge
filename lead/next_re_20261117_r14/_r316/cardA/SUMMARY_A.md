# R316 Card A Summary: 12-byte record init and zeroing loop

VERDICT: H2

Hashes (sha256):
- _r281_lead/insn.tsv = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (OK)
- ra2bench/gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (OK)
- out/reverse/symbols.json = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (OK)

TSV physical rows: 1392706; malformed: 0; blank: 0

Strict bodies: 0x7d482c = 105 rows ending 0x7d4974; 0x7d4a10 = 138 rows ending 0x7d4b91

## Key rows with bytes
- 0x7d48de mov ecx, dword ptr [0x87cba4] bytes=8b0da4cb8700 start=0x7d482c
- 0x7d48e4 mov edx, dword ptr [esi + 0x50] bytes=8b5650 start=0x7d482c
- 0x7d48e7 add eax, 0xc bytes=83c00c start=0x7d482c
- 0x7d48ea lea ecx, [ecx + ecx*2] bytes=8d0c49 start=0x7d482c
- 0x7d48ed lea ecx, [edx + ecx*4] bytes=8d0c8a start=0x7d482c
- 0x7d48f0 cmp eax, ecx bytes=3bc1 start=0x7d482c
- 0x7d4b20 lea eax, [ecx + ecx*2] bytes=8d0449 start=0x7d4a10
- 0x7d4b23 shl eax, 2 bytes=c1e002 start=0x7d4a10
- 0x7d4b26 mov edx, dword ptr [esi + 0x50] bytes=8b5650 start=0x7d4a10
- 0x7d4b2c and dword ptr [edx + eax - 4], 0 bytes=836402fc00 start=0x7d4a10
- 0x7d4b3d inc ecx bytes=41 start=0x7d4a10
- 0x7d4b42 jl 0x7d4b26 bytes=7ce2 start=0x7d4a10
- 0x7d4888 mov edi, 0x87cb20 bytes=bf20cb8700 start=0x7d482c
- 0x7d488d cmp dword ptr [esi + 0x50], edi bytes=397e50 start=0x7d482c
- 0x7d4890 jne 0x7d48b9 bytes=7527 start=0x7d482c
- 0x7d48b0 push eax bytes=50 start=0x7d482c

No decoded row at 0x7d48e1 (mid-instruction) or at fake 0x7d48df.

## Exact-token hit summary
- 0x87cba4: 3 hit(s) at 0x7d48de, 0x7d4b96, 0x7d5a32
- 0x87cba0: 2 hit(s) at 0x7d4892, 0x7d48a9
- 0x87cb20: 3 hit(s) at 0x7d13fc, 0x7d14ed, 0x7d4888

Direct call xrefs to 0x7c9430: 54

## PE anchors
- 0x7d48de = 8b0da4cb87008b56
- 0x7d48e7 = 83c00c8d0c498d0c
- 0x7d4b20 = 8d0449c1e0028b56
- 0x7d4b42 = 7ce2eb02890f837d
- 0x7d4888 = bf20cb8700397e50
- 0x7d48b0 = 50e86ac1ffff83c4
- 0x87cba4 = 0a00000002000000
- 0x87cb20 = 050000c00b000000

## Derivations
- Count store at 0x87cba4: NONE in whole TSV; 0x7d48de is a read (mov ecx, [0x87cba4]).
- Pointer advanced by 12: 0x7d48e7 add eax, 0xc bytes=83c00c.
- Zero loop: 0x7d4b20..0x7d4b42, counter ecx, one dword per iteration
  (and dword ptr [edx+eax-4], 0 at 0x7d4b2c), stride 12, field +8 only;
  bound [0x87cb98]+[0x87cb9c], not 0x87cba4; no rep stos.
- Copy: 0x7d4888 mov edi, 0x87cb20; guard 0x7d488d cmp [esi+0x50], edi /
  0x7d4890 jne 0x7d48b9; alloc 0x7d4898 call 0x7c9430; copy 0x7d48b1 call 0x7d0a20.

## Controls
- HASHES: PASS (all three sha256 match expected values)
- POS-A1: PASS (row 0x7d48e7 add eax, 0xc bytes=83c00c advances a pointer by 0xc stride)
- POS-A2: PASS (rows 0x7d4b2c zero memory with a count-dependent stride/bound)
- NEG-A1: PASS (fake 0x7d48df: 0 decoded row(s), 0 with exact 0x87cba4 operand)
- NEG-A2: PASS (0x7d482c strict body: 0 decoded row(s) in 0x7d4b20..0x7d4b42)
- BODY1_STRICT: PASS (105 rows, 0x7d482c..0x7d4974)
- BODY2_STRICT: PASS (138 rows, 0x7d4a10..0x7d4b91)
- PE_ANCHORS: PASS (all 6 code anchor PE byte prefixes match TSV bytes)

## Not established
- No static write/increment of 0x87cba4 anywhere in the TSV.
- No zeroing of record fields +0 or +4; no rep stos in the loop.
- No 0x87cba4-derived bound for the zeroing loop (uses 0x87cb98/0x87cb9c).
- No runtime values claimed; PE data windows are static bytes only.

VERDICT: H2

