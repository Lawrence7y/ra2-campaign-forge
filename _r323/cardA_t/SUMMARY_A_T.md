# R323T Card A summary

Verdict: H2

Reason: both parent-slot writes are in the same strict ret body, use the same base register, carry the same vtable constant, and no direct call target in the body is itself a decoded slot write.

## Exact counts

TSV rows: 1392706 expected 1392706
Operand rows containing 0x6cc or 0x734: 1559, of which memory-offset rows 95 and token-only rows 1464
Decoded memory writes: total 22, offset 0x6cc 19, offset 0x734 3
Shared strict ret bounds: 0x665647:0x667a26 0x667a26:0x6686b1
Shared base registers: esi
Shared write immediates: 0x7e4dd8
Preceding vptr-write peers: 0x6cc 0 of 19 write rows; 0x734 0 of 3 write rows; symbol 0x7e4dd8 peers 0x6cc 0, 0x734 0
Direct E8 calls inside body: 305, unique targets 22, call targets that are decoded slot writes 0
Vtable-constant refs inside body: 8
Store anchors present: 4 of 4; fake address 0x66a9d7 present: False

## PE anchors at the four store addresses

0x66a9d6 rva=0x26a9d6 section=.text offset=0x26a9d6 hex=c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e839aaebff8bd88daecc060000538bcde819dde0ff8b43108945108b4b14894d148b5318 dwords=0x4e7803c7 0x3c7007e 0x7e4dd8 0xc7c158b 0x8b52007f 0x248c8dd7 0xb8 0xebaa39e8 0x8dd88bff 0x6ccae 0xcd8b5300 0xe0dd19e8 0x10438bff 0x8b104589 0x4d89144b 0x18538b14
0x66a9dc rva=0x26a9dc section=.text offset=0x26a9dc hex=c703d84d7e008b157c0c7f00528bd78d8c24b8000000e839aaebff8bd88daecc060000538bcde819dde0ff8b43108945108b4b14894d148b53188955188b8424 dwords=0x4dd803c7 0x158b007e 0x7f0c7c 0x8dd78b52 0xb8248c 0x39e80000 0x8bffebaa 0xccae8dd8 0x53000006 0x19e8cd8b 0x8bffe0dd 0x45891043 0x144b8b10 0x8b144d89 0x55891853 0x24848b18
0x66af05 rva=0x26af05 section=.text offset=0x26af05 hex=c703784e7e00c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b5318 dwords=0x4e7803c7 0x3c7007e 0x7e4dd8 0xc7c158b 0x8b52007f 0x248c8dd7 0xb8 0xeba50ae8 0x8dd88bff 0x734ae 0xcd8b5300 0xe0d7eae8 0x10438bff 0x8b104589 0x4d89144b 0x18538b14
0x66af0b rva=0x26af0b section=.text offset=0x26af0b hex=c703d84d7e008b157c0c7f00528bd78d8c24b8000000e80aa5ebff8bd88dae34070000538bcde8ead7e0ff8b43108945108b4b14894d148b53188955188b8424 dwords=0x4dd803c7 0x158b007e 0x7f0c7c 0x8dd78b52 0xb8248c 0xae80000 0x8bffeba5 0x34ae8dd8 0x53000007 0xeae8cd8b 0x8bffe0d7 0x45891043 0x144b8b10 0x8b144d89 0x55891853 0x24848b18

Additional 64-byte anchors for all 22 decoded slot-write addresses are in result.txt section 7.

## Controls and hashes

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
Hash matches: tsv=True pe=True sym=True row_count=True
Positive controls: four store addresses present; body bounds present; vtable constants mapped by symbols.json; PE anchor bytes match decoded store bytes at all four anchors.
Negative controls: fake address 0x66a9d7 absent; no direct call target in body is itself a decoded slot write; the two parent-slot writes at 0x665ff9 and 0x66608e share strict ret bounds 0x665647:0x667a26, base esi, and immediate 0x7e4dd8, so no distinct strict-ret-body or base-register split exists for that pair.
Output character controls: CR=0 and backticks=0 in all three output files by construction.

## Turn count

Requested turns: 80; actual executor turns including budget check and file write: 38.
Careful scope: this is static decoded evidence only; it makes no runtime execution-order claim and no object identity claim beyond symbols.json mappings.
