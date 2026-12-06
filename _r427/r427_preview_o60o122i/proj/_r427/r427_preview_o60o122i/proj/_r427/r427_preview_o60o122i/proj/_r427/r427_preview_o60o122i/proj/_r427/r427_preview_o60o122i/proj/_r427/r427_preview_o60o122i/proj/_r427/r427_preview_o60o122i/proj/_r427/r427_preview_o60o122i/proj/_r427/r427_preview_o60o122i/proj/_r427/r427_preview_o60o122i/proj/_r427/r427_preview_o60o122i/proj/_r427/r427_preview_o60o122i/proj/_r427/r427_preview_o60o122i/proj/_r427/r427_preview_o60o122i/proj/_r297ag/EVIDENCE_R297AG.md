# R297AG Static Binary Evidence - callers, in-place initialization and reader event interface

## Questions and discriminators

Q1: does a decoded direct E8/E9 edge target the three-vtable body entry 0x5be9a5 or its first real instruction 0x5be9b0, and does 0x6a4f20 allocate a fresh object or initialize the object passed in ecx? H1 requires both an exact edge and allocator/fresh-pointer evidence; H2 is the in-place initializer result when allocator and fresh-pointer evidence are absent.

Q2: do the three calls in the two 0xac4b80 reader bodies mutate the published object, or only prepare a message before an indirect virtual call? H1 requires the published ecx to be passed as this or an argument to those callees or written back to 0xac4b80; H2 requires global-loaded ecx to be used only for mov edx,[ecx] and call dword ptr [edx], with callees operating on unrelated sources and zero write-back.

## Provenance and controls

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows, zero bad rows and zero duplicate addresses. Image base 0x400000. Positive control: bytes e8f1600000 at 0x40100a decode to call 0x407100. Negative control: byte at 0x6d024e is 0x8b, not c3. All Capstone detail decoding used small windows from TSV bytes or PE mapping; no whole-.text detail disassembly, no gamemd launch and no dynamic claim.

## Result A: exact caller exists, but 0x6a4f20 is in-place initialization

Among 71545 E8/E9 TSV rows, 71538 have full rel32 bytes; lead rule-D counts 24 operand-format mismatches caused by 24 short opcode-only rows whose TSV operand repeats the opcode rather than an absolute target. Exact decoded edges to audited targets are one and zero: 0x5be0a8 has bytes e803090000 and decodes call 0x5be9b0; zero exact edges target 0x5be9a5. The card-A claim that no exact edge exists was therefore too broad; lead rule-D and the free auditor agree on the raw bytes.

The ret-bounded body of 0x6a4f20 uses anchors 0x6a4f10 with byte c3 and 0x6a4fed with bytes c20400. It starts at 0x6a4f20 mov eax,[esp+4], then at 0x6a4f28 mov edi,ecx. It has eight direct E8 calls, zero FF15 import calls, zero allocator or heap imports, eleven memory writes whose bases are edi or esi derived from incoming ecx, and returns the same object at 0x6a4fe7 mov eax,edi. No fresh pointer is moved into the body base register. Therefore the callee does not create a fresh object; it initializes fields of the incoming object in place. Because H1 required allocator or fresh-pointer evidence, the supported verdict is H2 in-place initializer. The exact incoming edge is independent evidence of a guarded call context: Card A lists nearby guards test eax,eax / jl 0x5be6b8 and test ebp,ebp / je 0x5be0be.

## Result B: reader calls are message preparation, semantic label unresolved

Reader one body 0x6379b4-0x637a01 loads global 0xac4b80 at 0x6379ec, tests ecx at 0x6379f2, then uses mov edx,[ecx] at 0x6379f6 and call dword ptr [edx] at 0x6379ff with event id 0x11c7 at 0x6379fa. Reader two body 0x637a02-0x637a9a loads global at 0x637a80, compares ecx with ebx at 0x637a86, then uses mov edx,[ecx] at 0x637a8a and call dword ptr [edx] at 0x637a92 with event id 0x11c8 at 0x637a8d. Both readers have zero write-back to 0xac4b80.

The direct calls all occur before the global load and use unrelated this sources: 0x6379e7 calls 0x750920 with ecx from [eax+0x1d4]; 0x637a30 calls 0x4c66c0 with ecx equal to lea [esp+0x14]; 0x637a48 calls 0x6521c0 with ecx equal to 0x1b; 0x637a7b calls 0x750920 with ecx from [eax+0x1e0]. Callee bodies end with ret 8, ret 8 and ret 0x70 respectively; 0x4c66c0 calls 0x4068e0, 0x6521c0 calls WINMM timeGetTime through 0x7e1530, and none receives the global-loaded ecx. H2 message preparation is supported. Static bytes only prove an interface call with ids 0x11c7 and 0x11c8; no instruction, section or import names the object as a selection cache or event flag, so that semantic label remains unresolved-static.

## Recomputation and audit

Free executor #1708 wrote 180 lines to _r297ag/cardA/result.md, sha256 ff0ab36a7dee971b38eb320f87fcae949cb8a400a2ef30e3cdd9f155859d2069, 16 turns and 731 seconds with OVERTIME 12.18 min. It reported mixed evidence: one exact edge but no allocator and no fresh pointer. Free executor #1709 wrote 217 lines to _r297ag/cardB/result.md, sha256 04c333c499b1bf9833b02a6ea76ad404291695e5c3bb380257fa8dab1fdbdabc, 8 turns and 107 seconds, H2 with 29 checks PASS. Free auditor #1710 wrote 313 lines to _r297ag/audit/audit_result.md, sha256 fe1429b889a3540056741fca8f610f568d24f218fa6b7201aba0257e5af07bcf, 3 turns and 145 seconds, all eight claims PASS and the same card-A edge discrepancy noted.

Lead rule-D script _r297ag/lead/lead_ruleD.py reads raw PE bytes and TSV only. Its first run reported 32/36 because three row-count checks used inclusive end addresses and the mismatch check used zero rather than the measured 24 opcode-only rows; after correcting those counting scopes, the same raw data passes 36/36 in _r297ag/lead/lead_ruleD.txt. Auditor conclusions were not accepted on prose; every substantive number was recomputed by lead. No gamemd launch, no dynamic claim, no gate or FACT_INDEX edit, no meta-audit topic and no forensic orphan introduced by lead.
