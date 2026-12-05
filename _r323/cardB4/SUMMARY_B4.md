# S323 R4 B Summary

Verdict: H2

Requested budget: 80 turns. Actual turn count: not available. The emitted result records TURN_BUDGET requested=80 actual=not_available.

The static evidence shows two direct call sites reaching the common body, both targeting 0x6691e0. The caller-side base markers are syntactically distinct: caller 0x52d132 loads ECX from dword ptr [0x8871e0] and pushes EAX; caller 0x668f56 sets ECX from EDI and pushes ESI. In the body, ECX is copied to ESI at 0x6691f6 and the single stack argument is loaded into EDI at 0x6691ef. The store destination base is EBX, and EBX is set from ESP at 0x66a9b5 and 0x66aee4. Therefore the store destination base is not the call-site this register or the pushed object-base argument. H1 is not supported.

The paired immediate writes are to distinct parent slot offsets in the body. The first pair is adjacent to lea EBP,[ESI+0x6cc] at 0x66a9af and 0x66a9f9; the second pair is adjacent to lea EBP,[ESI+0x734] at 0x66aede and 0x66af28. The four store rows are all present in the TSV and use destination base EBX. The two vtable values map to different symbol classes. This supports H2 as a static, symbol-level classification of two object slots. No runtime execution-order claim, no object identity beyond symbols mapping, and no dynamic inference is made.

## Direct callers

- 0x0052d132: call 0x6691e0, bytes e8a9c01300, prior ret 0x52d0b3 at TSV row 430499.
- 0x00668f56: call 0x6691e0, bytes e885020000, prior ret 0x668be5 at TSV row 863333.

Direct caller count: 2. Distinct caller addresses: 2. Distinct decoded targets: 1.

## Store rows and destination base

- 0x0066a9d6: mov dword ptr [ebx], 0x7e4e78, bytes c703784e7e00, dest base EBX.
- 0x0066a9dc: mov dword ptr [ebx], 0x7e4dd8, bytes c703d84d7e00, dest base EBX.
- 0x0066af05: mov dword ptr [ebx], 0x7e4e78, bytes c703784e7e00, dest base EBX.
- 0x0066af0b: mov dword ptr [ebx], 0x7e4dd8, bytes c703d84d7e00, dest base EBX.

Store present count: 4. Store absent count: 0.

## Symbol mapping

- 0x007e4e78 maps by vtable_va to class ?$DynamicVectorClass@H, vfunc_count 7.
- 0x007e4dd8 maps by vtable_va to class ?$TypeList@H, vfunc_count 7.
- Class relation: different. Counts: 1 class for the first vtable, 1 class for the second vtable.

## Exact counts

- TSV rows: 1392706.
- Body rows in 0x6691ce..0x66b8ee: 2728.
- Direct callers: 2.
- Distinct direct caller addresses: 2.
- Store addresses present: 4.
- Store addresses absent: 0.
- Fake address 0x66a9d7 count: 0.
- PE image base: 0x00400000.
- Result bytes: 205110.
- Result lines: 2877.
- Result CR count: 0.
- Result backtick count: 0.

## PE anchors

All anchors are 64-byte bounded reads from .text with image base 0x00400000. Little-endian dword decode uses 16 dwords from each 64-byte window.

- store va=0x0066a9d6 file_off=0x0026a9d6 bytes=c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e839aaebff8bd88daecc060000538bcde819dde0ff8b43108945108b4b14894d148b5318 dwords=0x4e7803c7,0x03c7007e,0x007e4dd8,0x0c7c158b,0x8b52007f,0x248c8dd7,0x000000b8,0xebaa39e8,0x8dd88bff,0x0006ccae,0xcd8b5300,0xe0dd19e8,0x10438bff,0x8b104589,0x4d89144b,0x18538b14
- store va=0x0066a9dc file_off=0x0026a9dc bytes=c703d84d7e008b157c0c7f00528bd78d8c24b8000000e839aaebff8bd88daecc060000538bcde819dde0ff8b43108945108b4b14894d148b53188955188b8424 dwords=0x4dd803c7,0x158b007e,0x007f0c7c,0x8dd78b52,0x00b8248c,0x39e80000,0x8bffebaa,0xccae8dd8,0x53000006,0x19e8cd8b,0x8bffe0dd,0x45891043,0x144b8b10,0x8b144d89,0x55891853,0x24848b18
- store va=0x0066af05 file_off=0x0026af05 bytes=c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b5318 dwords=0x4e7803c7,0x03c7007e,0x007e4dd8,0x0c7c158b,0x8b52007f,0x248c8dd7,0x000000b8,0xeba50ae8,0x8dd88bff,0x000734ae,0xcd8b5300,0xe0d7eae8,0x10438bff,0x8b104589,0x4d89144b,0x18538b14
- store va=0x0066af0b file_off=0x0026af0b bytes=c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b53188955188b8424 dwords=0x4dd803c7,0x158b007e,0x007f0c7c,0x8dd78b52,0x00b8248c,0x0ae80000,0x8bffeba5,0x34ae8dd8,0x53000007,0xeae8cd8b,0x8bffe0d7,0x45891043,0x144b8b10,0x8b144d89,0x55891853,0x24848b18
- caller va=0x0052d132 file_off=0x0012d132 bytes=e8a9c013008b0d48708800518b0de0718800e8574d1400a1e071880068286282008b908414000089155cb2a8008b8894140000890d70b2a8008b909c14000089 dwords=0x13c0a9e8,0x480d8b00,0x51008870,0x71e00d8b,0x57e80088,0xa100144d,0x008871e0,0x82622868,0x84908b00,0x89000014,0xa8b25c15,0x94888b00,0x89000014,0xa8b2700d,0x9c908b00,0x89000014
- caller va=0x00668f56 file_off=0x00268f56 bytes=e885020000568bcfe84d0000008bcee8a68d0b00a138b2a80085c0741d83f8057418b8010000008bcf5056e8cab600005f5e5d5b83c42cc2040033c08bcf5056 dwords=0x000285e8,0xcf8b5600,0x00004de8,0xe8ce8b00,0x000b8da6,0xa8b238a1,0x74c08500,0x05f8831d,0x01b81874,0x8b000000,0xe85650cf,0x0000b6ca,0x5b5d5e5f,0xc22cc483,0xc0330004,0x5650cf8b

## Controls

Positive controls:

- TSV sha256 equals the card value 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE sha256 equals the card value 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Symbols sha256 equals the card value 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- TSV row count equals 1392706.
- All four store addresses are present in the TSV.
- At least one direct caller was found; count is 2.
- PE image base equals 0x00400000.

Negative controls:

- Fake address 0x66a9d7 has count 0.
- Store absent count is 0.
- No CR bytes in result.txt.
- No backtick bytes in result.txt.
- No runtime execution, no gamemd.exe launch, and no whole-text detail disassembly were used.

## Hashes

- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Symbols: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

## Output files

- /home/t628/projects/ra2-campaign-forge/_r323/cardB4/evidence.py
- /home/t628/projects/ra2-campaign-forge/_r323/cardB4/result.txt
- /home/t628/projects/ra2-campaign-forge/_r323/cardB4/SUMMARY_B4.md
