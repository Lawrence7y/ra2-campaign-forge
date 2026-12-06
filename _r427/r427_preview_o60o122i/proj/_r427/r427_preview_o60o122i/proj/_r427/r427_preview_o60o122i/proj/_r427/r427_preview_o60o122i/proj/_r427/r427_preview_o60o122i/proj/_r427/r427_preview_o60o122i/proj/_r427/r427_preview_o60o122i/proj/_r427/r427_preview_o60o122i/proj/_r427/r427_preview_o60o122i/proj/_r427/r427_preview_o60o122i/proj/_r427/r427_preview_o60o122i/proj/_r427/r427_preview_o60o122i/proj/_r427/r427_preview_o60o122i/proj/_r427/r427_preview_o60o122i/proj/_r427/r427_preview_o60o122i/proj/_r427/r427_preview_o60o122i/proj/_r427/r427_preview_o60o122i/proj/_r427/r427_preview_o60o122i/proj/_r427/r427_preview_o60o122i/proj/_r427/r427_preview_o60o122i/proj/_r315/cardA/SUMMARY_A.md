R315 CARD A SUMMARY - 12-byte record schema at 0x7d4b92

VERDICT: H1

The 12-byte stride, the count source, the table-base argument and the +4 key field are all established by the strict body. Both call sites pass the same private-table expression as the first-pushed argument and the lookup key as the second-pushed argument, matching the body stack offsets. Argument numbering note: under push-order numbering used by the card (first pushed ends at entry [esp+8]), the base is the first stack argument and the key is the second. Under ABI positional numbering (arg1=[esp+4]), the base is the second parameter and the key is the first. All derivations below use measured stack offsets so the naming is unambiguous.

=== HASHES AND ROW COUNT ===
_r281_lead/insn.tsv expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e actual=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=YES
ra2bench/gamemd.exe expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=YES
out/reverse/symbols.json expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 actual=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 match=YES
physical TSV row count: 1392706

=== CONTROLS ===
POS-A1 PASS: strict-body row 7d4b96 bytes 8b0da4cb8700 decodes mov ecx, dword ptr [0x87cba4] (read of count).
POS-A2 PASS: strict-body rows 7d4bb6 and 7d4bc5 bytes 397004 decode cmp dword ptr [eax+4], esi; esi comes from 7d4b9d bytes 8b742408, i.e. [esp+8] after push esi, which is entry [esp+4] (the second-pushed / key argument). The 12-byte stride is derived from the count at 7d4ba9 bytes 8d3c49 lea edi,[ecx+ecx*2] and 7d4bac bytes 8d3cba lea edi,[edx+edi*4], recomputed at 7d4bbb bytes 8d0c49 and 7d4bbe bytes 8d0c8a.
NEG-A1 PASS: zero decoded rows have mnemonic call and operand exactly 0x7d4b93; the only direct calls are to 0x7d4b92 at 7d48bd and 7d4a7b.
NEG-A2 PASS: zero strict-body rows decode to a memory destination. The body contains only register moves, lea, add, xor, compares, branches, push esi, push edi, pop edi, pop esi and ret. push and pop are implicit stack effects, not decoded memory operands; no instruction writes to a record field.

=== STRICT BODY DERIVATION ===
Function boundary: nearest earlier ret is 0x7d4b91, so the strict function body starts at 0x7d4b92 and ends at the first ret 0x7d4bce, exactly 25 decoded rows.
Base register at loop entry: at 0x7d4b92 (8b542408) edx = [esp+8] at entry = the first-pushed argument. After push esi at 0x7d4b9c, 0x7d4b9d (8b742408) loads esi = [esp+8] = entry [esp+4] = the second-pushed argument (key). At 0x7d4ba5 (8bc2) eax = edx, so the scan base register at loop entry is eax, holding the first-pushed table pointer.
Count source: 0x7d4b96 (8b0da4cb8700) ecx = dword ptr [0x87cba4].
First-entry check: 0x7d4ba1 (397204) cmp dword ptr [edx+4], esi.
Stride and bound: 0x7d4ba9 (8d3c49) edi = ecx*3; 0x7d4bac (8d3cba) edi = edx + edi*4 = base + 12*count, a one-past-end pointer. 0x7d4bbb (8d0c49) and 0x7d4bbe (8d0c8a) recompute the same bound in ecx.
Loop: 0x7d4baf (83c00c) add eax, 0xc advances one 12-byte record; 0x7d4bb2 (3bc7) cmp eax, edi and 0x7d4bb4 (7305) jae 0x7d4bbb terminate when eax >= base + 12*count.
Offset +4 comparison inside loop: 0x7d4bb6 (397004) cmp dword ptr [eax+4], esi; 0x7d4bb9 (75f4) jne 0x7d4baf continues the scan.
Hit/miss return: tail at 0x7d4bbb..0x7d4bc8 recomputes the bound; if eax >= bound, 0x7d4bca (33c0) xor eax,eax returns 0 on miss. Otherwise 0x7d4bc5 (397004) cmp dword ptr [eax+4], esi and 0x7d4bc8 (7402) je 0x7d4bcc leave eax as the matched record pointer (base + 12*i), returned after pop edi/pop esi/ret at 0x7d4bcc..0x7d4bce.
Field access in strict body: +4 is read at 0x7d4ba1, 0x7d4bb6 and 0x7d4bc5. +0 and +8 are never decoded in the strict body. No strict-body row writes to any record; the only memory reads are [esp+8], [0x87cba4] and [base+4]/[eax+4].

=== CALL SITES ===
Call site 1: 0x7d48b9 push dword ptr [esi+0x50] (first-pushed -> base at callee [esp+8]); 0x7d48bc push ebx (second-pushed -> key at callee [esp+4]); 0x7d48bd call 0x7d4b92. The table expression [esi+0x50] was set at 0x7d48a0 from the call to 0x7c9430 whose argument at 0x7d4892 is dword ptr [0x87cba0]; 0x7d4888 loads 0x87cb20 into edi and 0x7d488d compares it with [esi+0x50]. After the call, 0x7d48db writes dword ptr [eax+8] (field +8 of the returned record).
Call site 2: 0x7d4a75 push dword ptr [esi+0x50] (first-pushed -> base); 0x7d4a78 push dword ptr [ebp+8] (second-pushed -> key); 0x7d4a7b call 0x7d4b92. The same [esi+0x50] expression is used. Result is taken at 0x7d4a80 mov edi,eax, then 0x7d4a83 add edi,8 and 0x7d4a87 mov ebx,[edi], reading field +8 of the returned record.
Both call sites therefore pass the same private table expression as argument one in push order and the lookup key as argument two.

=== PE ANCHORS ===
imagebase=0x400000
anchor 0x7d4b92 section=.text rva=0x3d4b92 fileoff=0x3d4b92 bytes16=8b5424088b0da4cb8700568b74240839
anchor 0x7d4b96 section=.text rva=0x3d4b96 fileoff=0x3d4b96 bytes16=8b0da4cb8700568b742408397204578b
anchor 0x7d4ba9 section=.text rva=0x3d4ba9 fileoff=0x3d4ba9 bytes16=8d3c498d3cba83c00c3bc77305397004
anchor 0x7d4bbb section=.text rva=0x3d4bbb fileoff=0x3d4bbb bytes16=8d0c498d0c8a3bc17305397004740233
anchor 0x7d4bce section=.text rva=0x3d4bce fileoff=0x3d4bce bytes16=c3e837c8ffff83c058c3e82ec8ffff83
anchor 0x7d48bd section=.text rva=0x3d48bd fileoff=0x3d48bd bytes16=e8d00200005985c0590f84960000008b
anchor 0x7d4a7b section=.text rva=0x3d4a7b fileoff=0x3d4a7b bytes16=e8120100008bf85983c708598b1feb1d
anchor 0x87cba4 section=.data rva=0x47cba4 fileoff=0x47cba4 bytes16=0a00000002000000ec9b7f0008000000

=== EXACT-TOKEN HIT SUMMARY ===
8 rows in the whole TSV contain exact tokens 0x87cba4, 0x87cba0 or 0x87cb20 in the operands field; see result.txt for each row with its enclosing function start.

=== WHAT THE EVIDENCE DOES NOT ESTABLISH ===
1. Runtime value of the count: only the static file bytes at 0x87cba4 are measured (0a000000); no runtime value is used or claimed.
2. Semantics or type of field +0: no read or write of [record+0] appears in the strict body.
3. Semantics of field +8 inside the strict body: +8 is only observed outside the body at 0x7d48db (write) and 0x7d4a87 (read); the body itself never touches +8.
4. That 0x87cba0 and 0x87cb20 are the same object as [esi+0x50]: the bytes show 0x87cba0 passed to 0x7c9430 and 0x87cb20 compared with [esi+0x50], but no dynamic identity proof is available.
5. Whether the 12*count bound includes a sentinel or a one-past-end entry beyond the observed pointer arithmetic.
6. Table ownership, lifetime or allocation size beyond the decoded base pointer and count load.
7. Any write to a record by the strict body: none exists; the writes to +8 are in call-site code, not in the function under test.
8. Any behavior dependent on runtime state, DirectDraw, Win32 injection or values not present in the static bytes.
