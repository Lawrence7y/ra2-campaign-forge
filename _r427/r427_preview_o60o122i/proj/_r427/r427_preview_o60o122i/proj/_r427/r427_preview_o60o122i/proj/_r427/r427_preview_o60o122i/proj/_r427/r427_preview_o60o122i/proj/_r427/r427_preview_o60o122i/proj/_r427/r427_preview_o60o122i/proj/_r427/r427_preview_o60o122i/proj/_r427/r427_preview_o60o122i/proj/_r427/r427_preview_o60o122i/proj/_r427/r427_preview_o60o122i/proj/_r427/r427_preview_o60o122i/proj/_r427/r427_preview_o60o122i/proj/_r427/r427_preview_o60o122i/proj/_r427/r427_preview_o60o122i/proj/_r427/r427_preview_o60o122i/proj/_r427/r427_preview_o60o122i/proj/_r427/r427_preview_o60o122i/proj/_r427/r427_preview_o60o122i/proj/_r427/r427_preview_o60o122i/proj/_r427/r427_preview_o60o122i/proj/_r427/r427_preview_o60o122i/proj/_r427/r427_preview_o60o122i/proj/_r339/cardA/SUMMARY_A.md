R339 CARD A - STATIC EVIDENCE: 0xb78b9c HeapCreate HANDLE OWNERSHIP AND INSERTION-ENTRY CALLERS
All addresses are VA. Corpus = linear disassembly insn.tsv. No gamemd launch, no dynamic inference.

== SECTION 1: SOURCE INTEGRITY ==
insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
insn.tsv physical lines = 1392706 ; parse failures = 0
gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE ImageBase = 0x400000 ; .text VA=0x401000 raw=0x1000 rawsize=0x3e0000 vsize=0x3df38d
import heapcreate : dll=KERNEL32.dll IAT/thunk VA=0x7e1298
import CreateHeap : NOT PRESENT in import table (zero hits)

== SECTION 2: ALL REFERENCES TO 0xb78b9c ==
total decoded references = 17 ; writers = 1 ; writer set = 0x7cf6ca
[R] L1358423 0x7c9422 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1358474 0x7c94ad ff359c8bb700 push dword ptr [0xb78b9c]
[W] L1368012 0x7cf6ca a39c8bb700 mov dword ptr [0xb78b9c], eax  <== HeapCreate eax -> 0xb78b9c (preceded by test eax,eax)
[R] L1368017 0x7cf6da ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368045 0x7cf72d ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368055 0x7cf74b ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368057 0x7cf753 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368075 0x7cf786 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368334 0x7cfaa6 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368653 0x7cfe3e ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368664 0x7cfe6f ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1368680 0x7cfea3 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1369072 0x7d0349 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1370197 0x7d0ff4 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1370231 0x7d1047 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1370271 0x7d10b0 ff359c8bb700 push dword ptr [0xb78b9c]
[R] L1373435 0x7d33c3 ff359c8bb700 push dword ptr [0xb78b9c]
HeapCreate direct IAT call rows: L1368010/0x7cf6c2

== SECTION 3: HeapCreate / CreateHeap DIRECT CALLS + POST-16 DECODE ==
-- call 0x7cf6c2 bytes ff1598127e00 target KERNEL32.HeapCreate IAT 0x7e1298 at L1368010 ; ret-bounded func [0x7cf6b1 .. 0x7cf6e8]
   post-16 decoded rows:
     L1368011 0x7cf6c8 85c0 test eax, eax
     L1368012 0x7cf6ca a39c8bb700 mov dword ptr [0xb78b9c], eax  <== WRITE 0xb78b9c
     L1368013 0x7cf6cf 7415 je 0x7cf6e6
     L1368014 0x7cf6d1 e8a9000000 call 0x7cf77f
     L1368015 0x7cf6d6 85c0 test eax, eax
     L1368016 0x7cf6d8 750f jne 0x7cf6e9
     L1368017 0x7cf6da ff359c8bb700 push dword ptr [0xb78b9c]
     L1368018 0x7cf6e0 ff1590117e00 call dword ptr [0x7e1190]
     L1368019 0x7cf6e6 33c0 xor eax, eax
     L1368020 0x7cf6e8 c3 ret 
     L1368021 0x7cf6e9 6a01 push 1
     L1368022 0x7cf6eb 58 pop eax
     L1368023 0x7cf6ec c3 ret 
     L1368024 0x7cf6ed 53 push ebx
     L1368025 0x7cf6ee 33db xor ebx, ebx
     L1368026 0x7cf6f0 391d948bb700 cmp dword ptr [0xb78b94], ebx

caller chain of HeapCreate-writer function 0x7cf6b1:
  direct caller L1365183 0x7cd868 bytes e8441e0000 call 0x7cf6b1 ; ret-bounded caller func [0x7cd80f .. 0x7cd90b]
    ZERO static direct callers of 0x7cd80f (entry likely reached via import/table/indirect path)

== SECTION 4: DIRECT CALLS TO INSERTION ENTRIES 0x7cfb13 / 0x7cfbdf ==
target 0x7cfb13 : direct call count = 3
  -- caller L1358457 0x7c9484 bytes e88a660000 call 0x7cfb13 ; ret-bounded caller func [0x7c946e .. 0x7c94bb]
     before-12:
       L1358445 0x7c9468 59 pop ecx
       L1358446 0x7c9469 75de jne 0x7c9449
       L1358447 0x7c946b 33c0 xor eax, eax
       L1358448 0x7c946d c3 ret 
       L1358449 0x7c946e 56 push esi
       L1358450 0x7c946f 8b742408 mov esi, dword ptr [esp + 8]
       L1358451 0x7c9473 3b3584c58700 cmp esi, dword ptr [0x87c584]
       L1358452 0x7c9479 57 push edi
       L1358453 0x7c947a 7721 ja 0x7c949d
       L1358454 0x7c947c 6a09 push 9
       L1358455 0x7c947e e872450000 call 0x7cd9f5
       L1358456 0x7c9483 56 push esi
     after-12:
       L1358458 0x7c9489 6a09 push 9
       L1358459 0x7c948b 8bf8 mov edi, eax
       L1358460 0x7c948d e8c4450000 call 0x7cda56
       L1358461 0x7c9492 83c40c add esp, 0xc
       L1358462 0x7c9495 85ff test edi, edi
       L1358463 0x7c9497 7404 je 0x7c949d
       L1358464 0x7c9499 8bc7 mov eax, edi
       L1358465 0x7c949b eb1c jmp 0x7c94b9
       L1358466 0x7c949d 85f6 test esi, esi
       L1358467 0x7c949f 7503 jne 0x7c94a4
       L1358468 0x7c94a1 6a01 push 1
       L1358469 0x7c94a3 5e pop esi

  -- caller L1370169 0x7d0fb6 bytes e858ebffff call 0x7cfb13 ; ret-bounded caller func [0x7d0f45 .. 0x7d107c]
     before-12:
       L1370157 0x7d0f9a 3b3584c58700 cmp esi, dword ptr [0x87c584]
       L1370158 0x7d0fa0 7742 ja 0x7d0fe4
       L1370159 0x7d0fa2 56 push esi
       L1370160 0x7d0fa3 53 push ebx
       L1370161 0x7d0fa4 50 push eax
       L1370162 0x7d0fa5 e81ef0ffff call 0x7cffc8
       L1370163 0x7d0faa 83c40c add esp, 0xc
       L1370164 0x7d0fad 85c0 test eax, eax
       L1370165 0x7d0faf 7404 je 0x7d0fb5
       L1370166 0x7d0fb1 8bfb mov edi, ebx
       L1370167 0x7d0fb3 eb2b jmp 0x7d0fe0
       L1370168 0x7d0fb5 56 push esi
     after-12:
       L1370170 0x7d0fbb 8bf8 mov edi, eax
       L1370171 0x7d0fbd 59 pop ecx
       L1370172 0x7d0fbe 85ff test edi, edi
       L1370173 0x7d0fc0 7422 je 0x7d0fe4
       L1370174 0x7d0fc2 8b43fc mov eax, dword ptr [ebx - 4]
       L1370175 0x7d0fc5 48 dec eax
       L1370176 0x7d0fc6 3bc6 cmp eax, esi
       L1370177 0x7d0fc8 7202 jb 0x7d0fcc
       L1370178 0x7d0fca 8bc6 mov eax, esi
       L1370179 0x7d0fcc 50 push eax
       L1370180 0x7d0fcd 53 push ebx
       L1370181 0x7d0fce 57 push edi

  -- caller L1373426 0x7d33ab bytes e863c7ffff call 0x7cfb13 ; ret-bounded caller func [0x7d3374 .. 0x7d33fc]
     before-12:
       L1373414 0x7d338b 6a01 push 1
       L1373415 0x7d338d 5e pop esi
       L1373416 0x7d338e 83c60f add esi, 0xf
       L1373417 0x7d3391 83e6f0 and esi, 0xfffffff0
       L1373418 0x7d3394 33ff xor edi, edi
       L1373419 0x7d3396 83fee0 cmp esi, -0x20
       L1373420 0x7d3399 773a ja 0x7d33d5
       L1373421 0x7d339b 3b1d84c58700 cmp ebx, dword ptr [0x87c584]
       L1373422 0x7d33a1 771d ja 0x7d33c0
       L1373423 0x7d33a3 6a09 push 9
       L1373424 0x7d33a5 e84ba6ffff call 0x7cd9f5
       L1373425 0x7d33aa 53 push ebx
     after-12:
       L1373427 0x7d33b0 6a09 push 9
       L1373428 0x7d33b2 8bf8 mov edi, eax
       L1373429 0x7d33b4 e89da6ffff call 0x7cda56
       L1373430 0x7d33b9 83c40c add esp, 0xc
       L1373431 0x7d33bc 85ff test edi, edi
       L1373432 0x7d33be 752b jne 0x7d33eb
       L1373433 0x7d33c0 56 push esi
       L1373434 0x7d33c1 6a08 push 8
       L1373435 0x7d33c3 ff359c8bb700 push dword ptr [0xb78b9c]
       L1373436 0x7d33c9 ff1578127e00 call dword ptr [0x7e1278]
       L1373437 0x7d33cf 8bf8 mov edi, eax
       L1373438 0x7d33d1 85ff test edi, edi

target 0x7cfbdf : direct call count = 0
  ZERO direct calls to 0x7cfbdf. Zero does NOT mean unused.
  Indirect/body analysis: 0x7cfbdf is not a prologue; it lies inside the same ret-bounded
  body whose prologue is 0x7cfb13 (push ebp at L1368366) and is reached by fall-through
  from the conditional jump at 0x7cfbdd. Direct calls into that body are the 0x7cfb13 hits.
  No statically-resolvable import/table entry names 0x7cfbdf; computed targets unexcluded.
previous-byte boundary exclusion:
  0x7cfb12 : direct-call-as-target hits = 0 ; byte at 0x7cfb12 = c3 ret (not a call instruction)
  0x7cfbde : addr not found in corpus ; call-as-target hits = 0
data/operand references to key addresses (possible table or computed targets, capped 40):

== SECTION 5: POSITIVE / NEGATIVE CONTROLS + BYTE/DECODE RECONCILIATION ==
positive 0x7cfe92 VirtualAlloc IAT call : L1368674 0x7cfe92 ff1594127e00 call dword ptr [0x7e1294]
positive 0x7cf6ca HeapCreate-eax store : L1368012 0x7cf6ca a39c8bb700 mov dword ptr [0xb78b9c], eax
negative control: 0x401000 first 16 rows (first bytes of corpus):
  L1 0x401000 53 push ebx
  L2 0x401001 56 push esi
  L3 0x401002 57 push edi
  L4 0x401003 8bf1 mov esi, ecx
  L5 0x401005 ba00400000 mov edx, 0x4000
  L6 0x40100a e8f1600000 call 0x407100
  L7 0x40100f 8d7e28 lea edi, [esi + 0x28]
  L8 0x401012 ba64000000 mov edx, 0x64
  L9 0x401017 8bcf mov ecx, edi
  L10 0x401019 e8e2600000 call 0x407100
  L11 0x40101e 8d5e50 lea ebx, [esi + 0x50]
  L12 0x401021 ba00200000 mov edx, 0x2000
  L13 0x401026 8bcb mov ecx, ebx
  L14 0x401028 e8d3600000 call 0x407100
  L15 0x40102d ba0a000000 mov edx, 0xa
  L16 0x401032 8bcf mov ecx, edi
negative verdict: NO relevant writer/HeapCreate IAT call in first 16 rows
reconcile ff359c8bb700 (push [0xb78b9c]): raw occurrences=16 decoded rows=16 MATCH
reconcile a39c8bb700 (mov [0xb78b9c],eax): raw occurrences=1 decoded rows=1 MATCH

== SECTION 6: CONCLUSIONS ==
H1 single-owner construction: SUPPORTED (write side + 0x7cfb13 direct chain)
  - Exactly one writer of 0xb78b9c: 0x7cf6ca, a direct store of HeapCreate return eax,
    located in ret-bounded function [0x7cf6b1..0x7cf6e8], itself directly called at 0x7cd868.
  - 0x7cfb13 has 3 direct callers: 0x7c9484, 0x7d0fb6, 0x7d33ab (full context above).
  - Caveat: static evidence cannot prove 0x7cd868 is an imported-global initialization path;
    it reads version globals 0xb781c8..0xb781d4 before the call, only consistent with that.
H2 multiple writers / zero HeapCreate direct write: REFUTED (writer count=1, HeapCreate-eax store present).
H3 indirect/table-only insertion entry with no direct caller: REFUTED for the containing body
  (0x7cfb13 has direct callers). 0x7cfbdf has zero direct calls but is an internal fall-through
  site inside that body, not a separate target; computed/indirect reach cannot be excluded.
PRIMARY: H1 is best supported, with the global-init caveat and the 0x7cfbdf-internal caveat.
Still not excluded: (a) true imported-global-constructor identity of 0x7cd868; (b) any computed
  indirect call reaching 0x7cfbdf; (c) a second handle via a non-0xb78b9c alias (out of scope).

== REPRODUCIBLE COMMAND SUMMARY ==
One-shot python3 script: read TSV raw bytes + line split + single scan for patterns; pefile for imports;
capstone not needed (corpus already decoded). See card /lead/next_re_20261117_r14/_cards/r339_owner.md.
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
hits: 0xb78b9c refs=17 (W=1) ; HeapCreate direct calls=1 ; call 0x7cfb13=3 ; call 0x7cfbdf=0
conclusion: H1 primary (caveated), H2 refuted, H3 refuted-for-body.
