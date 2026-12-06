# R297AS static evidence

Question A: is 0x7c970c, the sole outgoing target of generic helper 0x7c978a, a construction root or another generic runtime helper.
Question B: do the dereference reads at 0x429331 and 0x6933a4 access the MouseClass vptr cell at 0x87f7e8, and do the listed 0x67e870 callers show construction patterns.

## Controls and hashes
| item | value |
|---|---|
| PE sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| PE sha256 expected | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| PE sha256 OK | True |
| TSV sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| TSV sha256 expected | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| TSV sha256 OK | True |
| TSV rows | 1392706 |
| TSV rows expected | 1392706 |
| TSV rows OK | True |
| sections | .text 0x401000, .rdata 0x7e1000, .data 0x812000, .rsrc 0xb7a000, .detour 0xb93000 |

## Card A: helper target 0x7c970c
section for 0x7c970c: .text raw offset 0x3c970c
PE bytes at 0x7c970c (64): 56e8af270000ff35c08bb700e8607900008b15c08bb700598b0dbc8bb7008bf12bf283c6043bc6733d52e84279000083c01050ff35c08bb700e8fb77000083c4
PE bytes at 0x7c978a (24): ff742404e879fffffff7d81bc059f7d848c36880000000e8
decoded rows from 0x7c970c until ret:
| 0x7c970c | 56 | push | esi |
| 0x7c970d | e8af270000 | call | 0x7cbec1 |
| 0x7c9712 | ff35c08bb700 | push | dword ptr [0xb78bc0] |
| 0x7c9718 | e860790000 | call | 0x7d107d |
| 0x7c971d | 8b15c08bb700 | mov | edx, dword ptr [0xb78bc0] |
| 0x7c9723 | 59 | pop | ecx |
| 0x7c9724 | 8b0dbc8bb700 | mov | ecx, dword ptr [0xb78bbc] |
| 0x7c972a | 8bf1 | mov | esi, ecx |
| 0x7c972c | 2bf2 | sub | esi, edx |
| 0x7c972e | 83c604 | add | esi, 4 |
| 0x7c9731 | 3bc6 | cmp | eax, esi |
| 0x7c9733 | 733d | jae | 0x7c9772 |
| 0x7c9735 | 52 | push | edx |
| 0x7c9736 | e842790000 | call | 0x7d107d |
| 0x7c973b | 83c010 | add | eax, 0x10 |
| 0x7c973e | 50 | push | eax |
| 0x7c973f | ff35c08bb700 | push | dword ptr [0xb78bc0] |
| 0x7c9745 | e8fb770000 | call | 0x7d0f45 |
| 0x7c974a | 83c40c | add | esp, 0xc |
| 0x7c974d | 85c0 | test | eax, eax |
| 0x7c974f | 7504 | jne | 0x7c9755 |
| 0x7c9751 | 33f6 | xor | esi, esi |
| 0x7c9753 | eb2c | jmp | 0x7c9781 |
| 0x7c9755 | 8b0dbc8bb700 | mov | ecx, dword ptr [0xb78bbc] |
| 0x7c975b | 2b0dc08bb700 | sub | ecx, dword ptr [0xb78bc0] |
| 0x7c9761 | a3c08bb700 | mov | dword ptr [0xb78bc0], eax |
| 0x7c9766 | c1f902 | sar | ecx, 2 |
| 0x7c9769 | 8d0c88 | lea | ecx, [eax + ecx*4] |
| 0x7c976c | 890dbc8bb700 | mov | dword ptr [0xb78bbc], ecx |
| 0x7c9772 | 8b442408 | mov | eax, dword ptr [esp + 8] |
| 0x7c9776 | 8901 | mov | dword ptr [ecx], eax |
| 0x7c9778 | 8305bc8bb70004 | add | dword ptr [0xb78bbc], 4 |
| 0x7c977f | 8bf0 | mov | esi, eax |
| 0x7c9781 | e844270000 | call | 0x7cbeca |
| 0x7c9786 | 8bc6 | mov | eax, esi |
| 0x7c9788 | 5e | pop | esi |
| 0x7c9789 | c3 | ret |  |
strict body length: 37 decoded rows
direct outgoing edges: 0x7c970d to 0x7cbec1, 0x7c9718 to 0x7d107d, 0x7c9736 to 0x7d107d, 0x7c9745 to 0x7d0f45, 0x7c9781 to 0x7cbeca
vtable literal stores in strict body: 0
offset 0x5518 writes in strict body: 0
sub esp patterns in strict body: 0
exact decoded E8 in-edges into 0x7c970c: 1
E8 in-edge sources: 0x7c978e
exact decoded E8 in-edges into fake 0x7c970d: 0 (negative control)
symbols.json records for target helpers: none
Card A verdict: H2 generic runtime helper family

## Card B: dereference reads and 0x67e870 callers
exact mov ecx, 0x87f7e8 rows: 3691
exact mov ecx, 0x87f7e9 rows (negative control): 0
write site 0x40d1b2 exact rows: [('0x40d1b2', 'mov', 'dword ptr [0x87f7e8], 0x7e1964')]
read site 0x429331 PE bytes (32): 8b15e8f78700505568e8f78700ff128bd885db7d0d68e8f78700e8edf7390083
context rows around 0x429331:
| 0x4292db | b80e000780 | mov | eax, 0x8007000e |
| 0x4292e0 | 5b | pop | ebx |
| 0x4292e1 | c21000 | ret | 0x10 |
| 0x4292e4 | 8b159ca28900 | mov | edx, dword ptr [0x89a29c] |
| 0x4292ea | 50 | push | eax |
| 0x4292eb | 55 | push | ebp |
| 0x4292ec | 689ca28900 | push | 0x89a29c |
| 0x4292f1 | ff12 | call | dword ptr [edx] |
| 0x4292f3 | 8bd8 | mov | ebx, eax |
| 0x4292f5 | 85db | test | ebx, ebx |
| 0x4292f7 | 7d0d | jge | 0x429306 |
| 0x4292f9 | 689ca28900 | push | 0x89a29c |
| 0x4292fe | e83af83900 | call | 0x7c8b3d |
| 0x429303 | 83c404 | add | esp, 4 |
| 0x429306 | 8b442420 | mov | eax, dword ptr [esp + 0x20] |
| 0x42930a | b904000000 | mov | ecx, 4 |
| 0x42930f | bfe8a67e00 | mov | edi, 0x7ea6e8 |
| 0x429314 | 8bf5 | mov | esi, ebp |
| 0x429316 | 33d2 | xor | edx, edx |
| 0x429318 | f3a7 | repe cmpsd | dword ptr [esi], dword ptr es:[edi] |
| 0x42931a | 7537 | jne | 0x429353 |
| 0x42931c | b9e8f78700 | mov | ecx, 0x87f7e8 |
| 0x429321 | 85c9 | test | ecx, ecx |
| 0x429323 | 750c | jne | 0x429331 |
| 0x429325 | 5f | pop | edi |
| 0x429326 | 5e | pop | esi |
| 0x429327 | 5d | pop | ebp |
| 0x429328 | b80e000780 | mov | eax, 0x8007000e |
| 0x42932d | 5b | pop | ebx |
| 0x42932e | c21000 | ret | 0x10 |
| 0x429331 | 8b15e8f78700 | mov | edx, dword ptr [0x87f7e8] |
| 0x429337 | 50 | push | eax |
| 0x429338 | 55 | push | ebp |
| 0x429339 | 68e8f78700 | push | 0x87f7e8 |
| 0x42933e | ff12 | call | dword ptr [edx] |
| 0x429340 | 8bd8 | mov | ebx, eax |
| 0x429342 | 85db | test | ebx, ebx |
| 0x429344 | 7d0d | jge | 0x429353 |
| 0x429346 | 68e8f78700 | push | 0x87f7e8 |
| 0x42934b | e8edf73900 | call | 0x7c8b3d |
| 0x429350 | 83c404 | add | esp, 4 |
| 0x429353 | 5f | pop | edi |
| 0x429354 | 5e | pop | esi |
| 0x429355 | 8bc3 | mov | eax, ebx |
| 0x429357 | 5d | pop | ebp |
| 0x429358 | 5b | pop | ebx |
| 0x429359 | c21000 | ret | 0x10 |
| 0x42935c | 90 | nop |  |
| 0x42935d | 90 | nop |  |
| 0x42935e | 90 | nop |  |
| 0x42935f | 90 | nop |  |
| 0x429360 | 8b54240c | mov | edx, dword ptr [esp + 0xc] |
| 0x429364 | 53 | push | ebx |
| 0x429365 | 56 | push | esi |
| 0x429366 | 57 | push | edi |
| 0x429367 | 85d2 | test | edx, edx |
| 0x429369 | 750b | jne | 0x429376 |
| 0x42936b | 5f | pop | edi |
| 0x42936c | 5e | pop | esi |
| 0x42936d | b803400080 | mov | eax, 0x80004003 |
| 0x429372 | 5b | pop | ebx |
| 0x429373 | c20c00 | ret | 0xc |
| 0x429376 | 8b442414 | mov | eax, dword ptr [esp + 0x14] |
| 0x42937a | b904000000 | mov | ecx, 4 |
| 0x42937f | bfc0367e00 | mov | edi, 0x7e36c0 |
| 0x429384 | 8bf0 | mov | esi, eax |
| 0x429386 | 33db | xor | ebx, ebx |
| 0x429388 | f3a7 | repe cmpsd | dword ptr [esi], dword ptr es:[edi] |
| 0x42938a | 743b | je | 0x4293c7 |
| 0x42938c | b904000000 | mov | ecx, 4 |
| 0x429391 | bf907c7f00 | mov | edi, 0x7f7c90 |
read site 0x6933a4 PE bytes (32): 8b15e8f787005053b9e8f78700ff5248881d404d8800eb0f8d442410b9e8f787
context rows around 0x6933a4:
| 0x693333 | 8b0d40768800 | mov | ecx, dword ptr [0x887640] |
| 0x693339 | 89153c4d8800 | mov | dword ptr [0x884d3c], edx |
| 0x69333f | 881d404d8800 | mov | byte ptr [0x884d40], bl |
| 0x693345 | 8b01 | mov | eax, dword ptr [ecx] |
| 0x693347 | ff5010 | call | dword ptr [eax + 0x10] |
| 0x69334a | 8b0d5035b700 | mov | ecx, dword ptr [0xb73550] |
| 0x693350 | 51 | push | ecx |
| 0x693351 | ff15fc137e00 | call | dword ptr [0x7e13fc] |
| 0x693357 | c6865a55000001 | mov | byte ptr [esi + 0x555a], 1 |
| 0x69335e | 5e | pop | esi |
| 0x69335f | 5b | pop | ebx |
| 0x693360 | 83c41c | add | esp, 0x1c |
| 0x693363 | c21000 | ret | 0x10 |
| 0x693366 | 8b542434 | mov | edx, dword ptr [esp + 0x34] |
| 0x69336a | 8b0da06f8800 | mov | ecx, dword ptr [0x886fa0] |
| 0x693370 | 8b02 | mov | eax, dword ptr [edx] |
| 0x693372 | 8b15a46f8800 | mov | edx, dword ptr [0x886fa4] |
| 0x693378 | 89442434 | mov | dword ptr [esp + 0x34], eax |
| 0x69337c | 0fbfc0 | movsx | eax, ax |
| 0x69337f | 2bc1 | sub | eax, ecx |
| 0x693381 | 0fbf4c2436 | movsx | ecx, word ptr [esp + 0x36] |
| 0x693386 | 2bca | sub | ecx, edx |
| 0x693388 | 51 | push | ecx |
| 0x693389 | 50 | push | eax |
| 0x69338a | e87177faff | call | 0x63ab00 |
| 0x69338f | 389e5a550000 | cmp | byte ptr [esi + 0x555a], bl |
| 0x693395 | 7471 | je | 0x693408 |
| 0x693397 | 381d404d8800 | cmp | byte ptr [0x884d40], bl |
| 0x69339d | 741d | je | 0x6933bc |
| 0x69339f | a0444d8800 | mov | al, byte ptr [0x884d44] |
| 0x6933a4 | 8b15e8f78700 | mov | edx, dword ptr [0x87f7e8] |
| 0x6933aa | 50 | push | eax |
| 0x6933ab | 53 | push | ebx |
| 0x6933ac | b9e8f78700 | mov | ecx, 0x87f7e8 |
| 0x6933b1 | ff5248 | call | dword ptr [edx + 0x48] |
| 0x6933b4 | 881d404d8800 | mov | byte ptr [0x884d40], bl |
| 0x6933ba | eb0f | jmp | 0x6933cb |
| 0x6933bc | 8d442410 | lea | eax, [esp + 0x10] |
| 0x6933c0 | b9e8f78700 | mov | ecx, 0x87f7e8 |
| 0x6933c5 | 50 | push | eax |
| 0x6933c6 | e86579e1ff | call | 0x4aad30 |
| 0x6933cb | 8bce | mov | ecx, esi |
| 0x6933cd | e8feb6e1ff | call | 0x4aead0 |
| 0x6933d2 | 889e5a550000 | mov | byte ptr [esi + 0x555a], bl |
| 0x6933d8 | ff15f8137e00 | call | dword ptr [0x7e13f8] |
| 0x6933de | 5e | pop | esi |
| 0x6933df | 5b | pop | ebx |
| 0x6933e0 | 83c41c | add | esp, 0x1c |
| 0x6933e3 | c21000 | ret | 0x10 |
| 0x6933e6 | 8b4c2434 | mov | ecx, dword ptr [esp + 0x34] |
| 0x6933ea | a15035b700 | mov | eax, dword ptr [0xb73550] |
| 0x6933ef | 8b11 | mov | edx, dword ptr [ecx] |
| 0x6933f1 | 3bd0 | cmp | edx, eax |
| 0x6933f3 | 7413 | je | 0x693408 |
| 0x6933f5 | 80be5a55000001 | cmp | byte ptr [esi + 0x555a], 1 |
| 0x6933fc | 750a | jne | 0x693408 |
| 0x6933fe | 8b06 | mov | eax, dword ptr [esi] |
| 0x693400 | 8bce | mov | ecx, esi |
| 0x693402 | ff908c000000 | call | dword ptr [eax + 0x8c] |
| 0x693408 | 5e | pop | esi |
| 0x693409 | 5b | pop | ebx |
| 0x69340a | 83c41c | add | esp, 0x1c |
| 0x69340d | c21000 | ret | 0x10 |
| 0x693410 | 26316900 | xor | dword ptr es:[ecx], ebp |
| 0x693414 | f9 | stc |  |
| 0x693415 | 316900 | xor | dword ptr [ecx], ebp |
| 0x693418 | a4 | movsb | byte ptr es:[edi], byte ptr [esi] |
| 0x693419 | 326900 | xor | ch, byte ptr [ecx] |
| 0x69341c | 66336900 | xor | bp, word ptr [ecx] |
| 0x693420 | e633 | out | 0x33, al |
| 0x693422 | 690008346900 | imul | eax, dword ptr [eax], 0x693408 |
caller start 0x72ad20 rows in window: 81
caller 0x72ad20 vtable stores 0, offset 0x5518 writes 0, sub esp 1
caller 0x72ad20 first rows: 0x72ad20 sub esp, 0x10 | 0x72ad23 mov edx, dword ptr [0x886fb4] | 0x72ad29 mov eax, ecx | 0x72ad2b mov ecx, dword ptr [0x886fb0] | 0x72ad31 push ebx | 0x72ad32 mov bl, byte ptr [0xa8eb7c] | 0x72ad38 push esi | 0x72ad39 mov esi, dword ptr [0x886fbc]
caller 0x72ad20 direct calls: 
caller start 0x533fd0 rows in window: 81
caller 0x533fd0 vtable stores 0, offset 0x5518 writes 0, sub esp 0
caller 0x533fd0 first rows: 0x533fd0 push ecx | 0x533fd1 push ebp | 0x533fd2 push esi | 0x533fd3 push edi | 0x533fd4 mov edi, edx | 0x533fd6 mov ebp, ecx | 0x533fd8 push 0x827d14 | 0x533fdd call 0x4068e0
caller 0x533fd0 direct calls: 0x533fdd 0x4068e0, 0x533ff5 0x4068e0, 0x53400b dword ptr [eax], 0x534020 0x4068e0, 0x534036 dword ptr [edx], 0x53404b 0x4068e0, 0x534061 dword ptr [eax], 0x534076 0x4068e0, 0x53408c dword ptr [edx], 0x5340a1 0x4068e0, 0x5340b7 dword ptr [eax]
caller start 0x4a8960 rows in window: 81
caller 0x4a8960 vtable stores 0, offset 0x5518 writes 0, sub esp 2
caller 0x4a8960 first rows: 0x4a8960 sub esp, 0x1c | 0x4a8963 push ebx | 0x4a8964 push esi | 0x4a8965 mov esi, dword ptr [esp + 0x28] | 0x4a8969 push edi | 0x4a896a mov eax, dword ptr [esi + 0xc] | 0x4a896d mov ecx, dword ptr [esi + 8] | 0x4a8970 mov edx, dword ptr [esi + 4]
caller 0x4a8960 direct calls: 0x4a897e 0x4068e0, 0x4a89bd 0x6d5f60, 0x4a89ca dword ptr [edx + 0xc], 0x4a89da 0x4068e0, 0x4a89ee 0x7bcae0, 0x4a89f4 0x7c8b3d, 0x4a8a04 0x7c8e17, 0x4a8a3a 0x7bc970, 0x4a8a61 0x4068e0, 0x4a8a77 0x4068e0
caller start 0x4c6320 rows in window: 81
caller 0x4c6320 vtable stores 0, offset 0x5518 writes 0, sub esp 0
caller 0x4c6320 first rows: 0x4c6320 mov eax, dword ptr [esp + 4] | 0x4c6324 push 0 | 0x4c6326 push 0x44 | 0x4c6328 push ecx | 0x4c6329 mov edx, dword ptr [eax] | 0x4c632b push eax | 0x4c632c call dword ptr [edx + 0xc] | 0x4c632f ret 4
caller 0x4c6320 direct calls: 0x4c632c dword ptr [edx + 0xc]
caller start 0x5349c0 rows in window: 81
caller 0x5349c0 vtable stores 0, offset 0x5518 writes 0, sub esp 1
caller 0x5349c0 first rows: 0x5349c0 sub esp, 0x5c | 0x5349c3 push ebx | 0x5349c4 push ebp | 0x5349c5 push esi | 0x5349c6 push edi | 0x5349c7 mov edi, ecx | 0x5349c9 mov ebp, dword ptr [0x7e14b0] | 0x5349cf lea eax, [esp + 0x1c]
caller 0x5349c0 direct calls: 0x5349f0 ebp, 0x534a03 ebp, 0x534a1a ebp, 0x534a2d ebp, 0x534a3a ebp, 0x534a48 0x4068e0, 0x534a63 0x69ae90, 0x534a90 dword ptr [edx], 0x534aa8 0x7c8e17, 0x534ac0 0x5b3c20
caller start 0x675210 rows in window: 81
caller 0x675210 vtable stores 0, offset 0x5518 writes 0, sub esp 1
caller 0x675210 first rows: 0x675210 sub esp, 8 | 0x675213 push ebx | 0x675214 push ebp | 0x675215 push esi | 0x675216 mov esi, ecx | 0x675218 push edi | 0x675219 mov eax, dword ptr [esi + 0x1194] | 0x67521f lea ebx, [esi + 0x1194]
caller 0x675210 direct calls: 0x675227 dword ptr [eax + 0xc], 0x675238 dword ptr [edx + 0xc], 0x675247 dword ptr [eax + 0xc], 0x675256 dword ptr [edx + 0xc], 0x675265 dword ptr [eax + 0xc], 0x675274 dword ptr [edx + 0xc], 0x675283 dword ptr [eax + 0xc], 0x675292 dword ptr [edx + 0xc], 0x6752a1 dword ptr [eax + 0xc], 0x6752b0 dword ptr [edx + 0xc], 0x6752bf dword ptr [eax + 0xc], 0x6752ce dword ptr [edx + 0xc]
caller start 0x67f9c0 rows in window: 81
caller 0x67f9c0 vtable stores 0, offset 0x5518 writes 0, sub esp 1
caller 0x67f9c0 first rows: 0x67f9c0 sub esp, 8 | 0x67f9c3 push esi | 0x67f9c4 push edi | 0x67f9c5 mov esi, ecx | 0x67f9c7 push 0 | 0x67f9c9 push 4 | 0x67f9cb push 0xa8ed78 | 0x67f9d0 mov eax, dword ptr [esi]
caller 0x67f9c0 direct calls: 0x67f9d3 dword ptr [eax + 0xc], 0x67f9e8 0x6cf240, 0x67f9f9 dword ptr [ecx + 0xc], 0x67fa0e 0x6cf240, 0x67fa1f dword ptr [edx + 0xc], 0x67fa36 dword ptr [eax + 0xc], 0x67fa57 dword ptr [edx + 0xc], 0x67fa99 dword ptr [edx + 8]
Card B verdict: see exact observations above; no runtime claim and no guessed numbers.

Artifacts: _r297as/EVIDENCE_R297AS.md generated by lead-executed script _r297as/lead_evidence.py. No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit.
