# R297AD Audit - Independent Recomputation

Static only. gamemd.exe never launched. All numbers from raw PE bytes + insn.tsv.

## Provenance

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476) PASS
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e) PASS
- CARD_A sha256: 1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a (expected 1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a) PASS
- CARD_B sha256: f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75 (expected f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75) PASS

ImageBase 0x400000; sections [('.text', '0x1000', '0x3df38d', '0x1000'), ('.rdata', '0x3e1000', '0x30074', '0x3e1000'), ('.data', '0x412000', '0x367be4', '0x412000'), ('.rsrc', '0x77a000', '0x18128', '0x47e000'), ('.detour', '0x793000', '0x2718', '0x497000')]

## Checks

- [PASS] hash PE | got=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 exp=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- [PASS] hash TSV | got=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e exp=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- [PASS] hash CARD_A | got=1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a exp=1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a
- [PASS] hash CARD_B | got=f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75 exp=f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75
- [PASS] ImageBase | 0x400000
- [PASS] TSV total rows | 1392706
- [PASS] installer body rows 0x6cfe20..0x6d024d | 389
- [PASS] 0x7d3374 body rows 0x7d3374..0x7d33fc | 54
- [PASS] C1 positive call 0x40100a | bytes=e8f1600000 target=0x407100
- [PASS] C2 negative byte 0x6d024e | 8b
- [PASS] C3 anchor 0x6cfe19 | c3
- [PASS] C3 anchor 0x6d024d | c3
- [PASS] C4 TSV bytes vs raw PE installer | mismatches=0
- [PASS] A vt-store 0x6cfe3c const 0x7e1fbc bytes | bytes=c707bc1f7e00 mnemonic=mov ops=dword ptr [edi], 0x7e1fbc
- [PASS] A vt-store 0x6cfe6e const 0x7edfac bytes | bytes=c707acdf7e00 mnemonic=mov ops=dword ptr [edi], 0x7edfac
- [PASS] A vt-store 0x6cfe86 const 0x7edfb4 bytes | bytes=c706b4df7e00 mnemonic=mov ops=dword ptr [esi], 0x7edfb4
- [PASS] A call 0x6cfe2b -> 0x6a4e60 | bytes=e83050fdff computed=0x6a4e60
- [PASS] A call 0x6cfe42 -> 0x4a2350 | bytes=e80925ddff computed=0x4a2350
- [PASS] A call 0x6d0241 -> 0x637060 | bytes=e81a6ef6ff computed=0x637060
- [PASS] A call target 0x6a4e60 not import thunk | thunk=False info=None
- [PASS] A call target 0x4a2350 not import thunk | thunk=False info=None
- [PASS] A call target 0x637060 not import thunk | thunk=False info=None
- [PASS] A allocator import thunks in body == 0 | 0
- [PASS] A provenance writes before store 0x6cfe3c | writes=[]
- [PASS] A provenance writes before store 0x6cfe6e | writes=[]
- [PASS] A provenance writes before store 0x6cfe86 | writes=[]
- [PASS] A esi=ecx at 0x6cfe24 | mov esi, ecx
- [PASS] A edi=esi+0x5518 at 0x6cfe30 | lea edi, [esi + 0x5518]
- [PASS] B first instr 0x7d3374 push ebx | 53
- [PASS] B sole ret at 0x7d33fc | byte=c3 ret_rows=['0x7d33fc']
- [PASS] B body size 137 bytes | 0x89
- [PASS] B E8 call 0x7d33a5 -> 0x7cd9f5 | observed 0x7d33a5->0x7cd9f5
- [PASS] B E8 call 0x7d33ab -> 0x7cfb13 | observed 0x7d33ab->0x7cfb13
- [PASS] B E8 call 0x7d33b4 -> 0x7cda56 | observed 0x7d33b4->0x7cda56
- [PASS] B E8 call 0x7d33df -> 0x7d06e8 | observed 0x7d33df->0x7d06e8
- [PASS] B E8 call 0x7d33ef -> 0x7d75e0 | observed 0x7d33ef->0x7d75e0
- [PASS] B E8 call count == 5 | 5
- [PASS] B FF15 call at 0x7d33c9 -> [0x7e1278] | [('0x7d33c9', '0x7e1278', 'ff1578127e00')]
- [PASS] B E9 count == 0 | 0
- [PASS] B zero E8/E9 edges into installer | targets_into=[]
- [PASS] B body read 0xb78b9c (push) | reads=['0xb78b9c'] writes=[]
- [PASS] B body zero global writes | writes=[]
- [PASS] B body zero vtable literal hits | {'0x7edfac': 0, '0x7edfb4': 0, '0x7e1fbc': 0}
- [PASS] B callees zero global writes | writes=[]
- [PASS] B callee 0x7cfb13 reads 0xb78b94,0xb78b98 | reads=['0xb78b98', '0xb78b94']
- [PASS] A/B installer reads 0xa8ed84 | present=True
- [PASS] A/B installer reads 0x8427cc | present=True
- [PASS] A/B installer reads none of three globals | overlap=[]
- [PASS] LE32 literal count 0xb78b94 | got=16 exp=16
- [PASS] LE32 literal count 0xb78b98 | got=13 exp=13
- [PASS] LE32 literal count 0xb78b9c | got=17 exp=17
- [PASS] LE32 literal count 0xb78b9d | got=0 exp=0

## Observed detail

- installer rows: 389; body rows: 54; body first=0x7d3374 last=0x7d33fc
- allocator imports present in PE: ['HeapAlloc', 'HeapCreate', 'HeapDestroy', 'HeapFree', 'HeapReAlloc', 'HeapSize', 'VirtualAlloc', 'VirtualFree']
- body E8 calls: [('0x7d33a5', '0x7cd9f5', 'e84ba6ffff'), ('0x7d33ab', '0x7cfb13', 'e863c7ffff'), ('0x7d33b4', '0x7cda56', 'e89da6ffff'), ('0x7d33df', '0x7d06e8', 'e804d3ffff'), ('0x7d33ef', '0x7d75e0', 'e8ec410000')]
- body FF15: [('0x7d33c9', '0x7e1278', 'ff1578127e00')]
- edges into installer: []
- body global reads=['0xb78b9c'] writes=[]; callee global reads=['0xb78b98', '0xb78b94'] writes=[]
- installer absolute reads include: ['0x8427cc', '0xa8ed84']

## Verdict

CONFIRMED: all numeric claims in both executor cards reproduced from raw bytes and corpus.
Card A verdict H1: single construction (three vt-stores share one THIS root chain; zero allocator calls in body).
Card B verdict H2: unrelated (zero E8/E9 edges into installer; zero vtable/global writes; installer reads different globals).
