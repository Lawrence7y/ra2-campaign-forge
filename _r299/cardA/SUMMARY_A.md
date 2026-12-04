# R299 Card A SUMMARY

## Verdict

H2.

The three helpers are generic small dispatch and validation routines with zero access to the cursor pair 0xb78bc0 / 0xb78bbc, zero rep movs, zero allocator frame signature, zero vtable literal stores and zero 0x5518 writes. The four exact E8 call sites are four adjacent thin argument-forwarding stubs, each of which pushes three arguments, calls 0x7cbe1c, cleans the stack with add esp 0xc and returns; none stores a pointer into the function-pointer range.

## Distinguishing observations (address and byte sequence)

1. Helper 0x7cbec1 strict body bytes 6a0d e82d1b0000 59 c3. It is push 0xd, direct E8 call to 0x7cd9f5, pop ecx, ret. Global refs to 0xb78bc0 and 0xb78bbc are both 0. rep movs 0, sub esp 0, vtable literal 0, 0x5518 0, absolute stores 0. The call to the 0x7c970c family is in the opposite direction: the whole-corpus in-edge census shows 0x7c970d (bytes e8af270000) calls INTO 0x7cbec1, and the same PE anchor at 0x7c970d then reads 0xb78bc0 via ff35c08bb700 and 8b15c08bb700. The cursor access lives in the caller, not in the helper body.

2. Helper 0x7cbeca strict body bytes 6a0d e8851b0000 59 c3. Same shape, direct E8 call to 0x7cda56. All cursor, rep movs, allocator, vtable and 0x5518 counts are 0. Its other in-edge is 0x7c9781 (bytes e844270000), again the 0x7c970c family calling in.

3. Helper 0x7cbed3 strict body bytes 56 8b742408 3b74240c 730d 8b06 85c0 7402 ffd0 83c604 ebed 5e c3. It is a bounded loop over a pointer range supplied on the stack: esi takes [esp+8], the limit is [esp+0xc], each dword is loaded with 8b06, tested with 85c0, and non-null entries are invoked through the single indirect call ffd0 at 0x7cbee4. That indirect call is to a pointer read from the range itself, not to an import or allocator thunk, and no vtable literal or 0x5518 write is present. Cursor global refs are 0.

4. The four call sites are e833000000 at 0x7cbde4, e822000000 at 0x7cbdf5, e813000000 at 0x7cbe04 and e804000000 at 0x7cbe13; all four decode to 0x7cbe1c (positive control at 0x7cbde4 matches). They do not share one function body: the region from the preceding ret at 0x7cbddb to the following ret at 0x7cbe1b decomposes into four separate ret-bounded wrappers, one call site each:
   - 0x7cbddc..0x7cbdec: push 0, push 0, push [esp+0xc], call 0x7cbe1c, add esp 0xc, ret
   - 0x7cbded..0x7cbdfd: push 0, push 1, push [esp+0xc], call 0x7cbe1c, add esp 0xc, ret
   - 0x7cbdfd..0x7cbe0c: push 1, push 0, push 0, call 0x7cbe1c, add esp 0xc, ret
   - 0x7cbe0d..0x7cbe1b: push 1, push 1, push 0, call 0x7cbe1c, add esp 0xc, ret
   In the 24-row span there are 10 pushes of immediates, 4 E8 calls and 0 stores through absolute addresses. This is argument forwarding into the dispatcher 0x7cbe1c, not registration into the range.

H1 is rejected because the helpers have no cursor read or write, no rep movs and no absolute store, and the wrappers store nothing into the range (CF_ABS_STORE_COUNT 0). H3 is rejected because there are no vtable literals 0x7e195c / 0x7edfac / 0x7f108c, no 0x5518 writes and no indirect import-style allocator call in any strict body; the only indirect call is ffd0 inside the pointer-range loop at 0x7cbee4.

## Strict body tables (first-real-instruction, ret-bounded)

- 0x7cbec1..0x7cbec9, 4 rows, 9 bytes:
  0x7cbec1 6a0d push 0xd
  0x7cbec3 e82d1b0000 call 0x7cd9f5
  0x7cbec8 59 pop ecx
  0x7cbec9 c3 ret

- 0x7cbeca..0x7cbed2, 4 rows, 9 bytes:
  0x7cbeca 6a0d push 0xd
  0x7cbecc e8851b0000 call 0x7cda56
  0x7cbed1 59 pop ecx
  0x7cbed2 c3 ret

- 0x7cbed3..0x7cbeec, 12 rows, 26 bytes:
  0x7cbed3 56 push esi
  0x7cbed4 8b742408 mov esi, dword ptr [esp + 8]
  0x7cbed8 3b74240c cmp esi, dword ptr [esp + 0xc]
  0x7cbedc 730d jae 0x7cbeeb
  0x7cbede 8b06 mov eax, dword ptr [esi]
  0x7cbee0 85c0 test eax, eax
  0x7cbee2 7402 je 0x7cbee6
  0x7cbee4 ffd0 call eax
  0x7cbee6 83c604 add esi, 4
  0x7cbee9 ebed jmp 0x7cbed8
  0x7cbeeb 5e pop esi
  0x7cbeec c3 ret

- 0x7cbde4..0x7cbdec, 3 rows, 9 bytes: call 0x7cbe1c, add esp 0xc, ret
- 0x7cbdf5..0x7cbdfd, 3 rows, 9 bytes: call 0x7cbe1c, add esp 0xc, ret

## Pattern counts per strict body

All five bodies: refs to 0xb78bc0 = 0, refs to 0xb78bbc = 0, rep movsd/movsb = 0, vtable literals = 0, 0x5518 writes = 0, sub esp = 0, stores through absolute addresses = 0.

- 0x7cbec1: E8 direct 1 (0x7cbec3 -> 0x7cd9f5), indirect calls 0
- 0x7cbeca: E8 direct 1 (0x7cbecc -> 0x7cda56), indirect calls 0
- 0x7cbed3: E8 direct 0, indirect calls 1 (ffd0 at 0x7cbee4)
- 0x7cbde4: E8 direct 1 (0x7cbde4 -> 0x7cbe1c)
- 0x7cbdf5: E8 direct 1 (0x7cbdf5 -> 0x7cbe1c)

No strict body calls 0x7c970c; the 0x7c970c family appears only as an in-edge source into the helpers.

## Exact E8 in-edge census (whole corpus)

- 0x7cbec1: 2 in-edges, from 0x7c970d (e8af270000) and 0x7cbe1d (e89f000000)
- 0x7cbeca: 2 in-edges, from 0x7c9781 (e844270000) and 0x7cbea8 (e81d000000)
- 0x7cbed3: 4 in-edges, from 0x7cbdc4 (e80a010000), 0x7cbdd3 (e8fb000000), 0x7cbe8b (e843000000) and 0x7cbe9c (e832000000)
- Negative controls 0x7cbec2, 0x7cbecb, 0x7cbed4: 0 E8 in-edges each
- Negative controls 0xb78bc1, 0xb78bbd: 0 operand references each

## Containing function analysis

Preceding ret before 0x7cbde4: 0x7cbddb. Following ret after 0x7cbe13: 0x7cbe1b. Row span 0x7cbddc..0x7cbe1b, 24 rows, four ret-terminated wrappers as listed above. Absolute-address stores 0, immediate pushes 10, E8 calls 4 (all to 0x7cbe1c). No pointer store into the range exists in the span.

## PE anchors (32 bytes, ImageBase 0x400000)

- 0x7cbec1 .text 6a0de82d1b000059c36a0de8851b000059c3568b7424083b74240c730d8b0685
- 0x7cbec9 .text c36a0de8851b000059c3568b7424083b74240c730d8b0685c07402ffd083c604
- 0x7cbeca .text 6a0de8851b000059c3568b7424083b74240c730d8b0685c07402ffd083c604eb
- 0x7cbed2 .text c3568b7424083b74240c730d8b0685c07402ffd083c604ebed5ec3558bec519bdd
- 0x7cbed3 .text 568b7424083b74240c730d8b0685c07402ffd083c604ebed5ec3558bec519bdd
- 0x7cbeec .text c3558bec519bdd7dfcff75fce8a801000059c9c3558bec51dd7dfcdbe2ff75fc
- 0x7cbde4 .text e83300000083c40cc36a006a01ff74240ce82200000083c40cc36a016a006a00
- 0x7cbdec .text c36a006a01ff74240ce82200000083c40cc36a016a006a00e81300000083c40c
- 0x7cbdf5 .text e82200000083c40cc36a016a006a00e81300000083c40cc36a016a016a00e804
- 0x7cbdfd .text c36a016a006a00e81300000083c40cc36a016a016a00e80400000083c40cc357
- 0x7c970d .text e8af270000ff35c08bb700e8607900008b15c08bb700598b0dbc8bb7008bf12b
- 0x7cbe1d .text e89f0000006a015f393d0482b7007511ff742408ff15a4117e0050ff15b0117e
- 0x7c9781 .text e8442700008bc65ec3ff742404e879fffffff7d81bc059f7d848c36880000000
- 0x7cbea8 .text e81d0000005fc3ff742408893d0482b700ff1514127e005fc36a0de82d1b0000
- 0x7cbdc4 .text e80a01000068a45d81006800208100e8fb00000083c410c36a006a00ff74240c
- 0x7cbdd3 .text e8fb00000083c410c36a006a00ff74240ce83300000083c40cc36a006a01ff74
- 0x7cbe8b .text e843000000595968dc5d810068d45d8100e832000000595985db5b7407e81d00
- 0x7cbe9c .text e832000000595985db5b7407e81d0000005fc3ff742408893d0482b700ff1514

## Hashes and evidence integrity

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches expected; rows 1392706, matches expected
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches expected
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688; image_base 00400000; no textual hits for any target address, cursor global or 0x7c970c
- result.txt sha256 a523cc7c3063ef579f0a65afe4dd0b6bc0948a2d2d07f1b63f0dc7fb07367b32, computed over lines 1 through 215 of result.txt

## Turn count

Requested 80 turns. Actual tool turns used at delivery: 8 (baseline read and hash pass, directory creation, script write, first run, one closure fix, successful run, full result read, summary write). Delivered as soon as the reproducible result existed. No gamemd.exe launch, no full detail disassembly, no whole-corpus in-memory retention.
