# S323 R3 Card A3 summary

## Verdict

H2: the stores at 0x66a9d6 and 0x66af05 lie on one fall-through path in the same ret-bounded body. The later write statically supersedes the earlier one. No runtime execution-order claim is made.

## Decisive evidence

- Common ret-bounded body: 0x6691ce exclusive to 0x66b8ee exclusive.
- Body cleanly bounded by rets: True.
- Body row count: 2726; printed as a centered 400-row excerpt because the card cap is 400.
- Ret boundaries in the original 0x669000..0x66b000 window: 2, at 0x6691c1 and 0x6691ce.
- Extended bounded ret scan 0x66b001..0x66c000: 1112 rows and 4 rets; the first following ret after all three targets is 0x66b8ee.
- Transfer instructions strictly between 0x66a9d6 and 0x66af05: 78.
- Diverting branches strictly between the two stores: 38; all 38 have both taken and fallthrough edges rejoining inside the 0x66a9d6..0x66af05 span.
- Diverting branches with an edge escaping the store span: 0.
- Direct calls between the stores: 40; treated as calls that return, not as control-flow arms bypassing the second store.
- Direct target regions inside the common body: 367 below 0x66a9d6, 38 between 0x66a9d6 and 0x66af05, 143 at or above 0x66af05, 306 outside the common body; total 548.
- The fallthrough instruction after 0x66a9d6 is 0x66a9dc, and no intervening branch leaves the store span.

## Writes in the common body

Destination operand from the first store: dword ptr [ebx]. Writes to that operand in the common body: 4.

- 0x66a9d6: c703784e7e00, mov dword ptr [ebx], 0x7e4e78
- 0x66a9dc: c703d84d7e00, mov dword ptr [ebx], 0x7e4dd8
- 0x66af05: c703784e7e00, mov dword ptr [ebx], 0x7e4e78
- 0x66af0b: c703d84d7e00, mov dword ptr [ebx], 0x7e4dd8

Static address order only; no runtime execution order is claimed.

## PE anchors

Image base: 0x400000.

- 0x66a9d6 file offset 0x26a9d6, anchor length 64: c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e839aaebff8bd88daecc060000538bcde819dde0ff8b43108945108b4b14894d148b5318
- 0x66af05 file offset 0x26af05, anchor length 64: c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b5318
- 0x66af0b file offset 0x26af0b, anchor length 64: c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b53188955188b8424

Little-endian dwords for 0x66a9d6: 0x4e7803c7 0x3c7007e 0x7e4dd8 0xc7c158b 0x8b52007f 0x248c8dd7 0x0000b8 0xebaa39e8 0x8dd88bff 0x06ccae 0xcd8b5300 0xe0dd19e8 0x10438bff 0x8b104589 0x4d89144b 0x18538b14

Little-endian dwords for 0x66af05: 0x4e7803c7 0x3c7007e 0x7e4dd8 0xc7c158b 0x8b52007f 0x248c8dd7 0x0000b8 0xeba50ae8 0x8dd88bff 0x0734ae 0xcd8b5300 0xe0d7eae8 0x10438bff 0x8b104589 0x4d89144b 0x18538b14

Little-endian dwords for 0x66af0b: 0x4dd803c7 0x158b007e 0x7f0c7c 0x8dd78b52 0xb8248c 0xae80000 0x8bffeba5 0x34ae8dd8 0x53000007 0xeae8cd8b 0x8bffe0d7 0x45891043 0x144b8b10 0x8b144d89 0x55891853 0x24848b18

## Hashes and corpus

- TSV SHA256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, match True.
- PE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, match True.
- Symbols SHA256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, match True.
- Streaming TSV line count: 1392706.
- Original window rows 0x669000..0x66b000: 2267.
- Window transfers: 487, including 2 rets.
- Symbol cross-check for the three vtable immediates: 3 class matches.

## Controls

- All three targets present in TSV: True.
- All three PE anchors are 64 bytes: True.
- All hash anchors match: True.
- At least one ret exists in the window: True.
- Corpus row count positive: True.
- Positive controls pass: True.
- Negative control fake 0x66a9d7 is not present in TSV and is not treated as a target: True.
- evidence.py, result.txt, and this summary contain zero CR bytes and zero backticks.

## Turn count

The initial card budget was 80 turns. Executor work used 32 assistant turns in this session, including probe, development, debugging, final run, and summary writes. Actual tool rounds were 24. No gamemd.exe process was launched.
