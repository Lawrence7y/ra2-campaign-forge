# R323B Lead Independent Recompute

## Question and discriminator
Question: does the slot +8 call consumed inside 0x595ce0 implement a named comparison operation, and do the derived and base vtables share that slot?
Discriminator: exact slot bytes in both vtables plus the target body; if both slot +8 values equal and the body compares element arrays, the shared operator== interpretation is supported, whereas differing slots or a non-comparison body would refute it.

## Measured evidence
- PE image: ra2bench/gamemd.exe, pefile section mapping from RVA to raw offsets.
- VTABLE 0x7ED94C (?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@): slots 0..0x1c = 005AD480 005ACA60 005ACBE0 005AC4C0 005ACC90 005AC4F0 005AC510 3EAAAAAB.
- VTABLE 0x7ED92C (?$VectorClass@PAU_WIN32_FIND_DATAA@@): slots 0..0x1c = 005AD430 005ACA60 005ACAA0 005ACB50 005ACB80 005ACBC0 005AC510 805A28. Earlier slots beyond 7 overlap adjacent data and are not class vfuncs.
- Both class records in out/reverse/symbols.json: vfunc_count=7; slot +4 is 005ACA60 for both classes. Crucially the two call sites use slot +8, not +4: raw bytes at 0x7ED94C+8 are e0 cb 5a 00 (0x5ACBE0), at 0x7ED92C+8 are a0 ca 5a 00 (0x5ACAA0). The earlier slot +4 equality is a consistency check only, not the called target.
- Comparison routine 005ACA60 strict body: push ebx; push esi; mov esi,[ecx+8]; push edi; mov edi,[esp+0x10]; cmp esi,[edi+8]; jne 005ACA96; xor edx,edx; test esi,esi; jle 005ACA8E; mov eax,[ecx+4]; mov ecx,[edi+4]; sub ecx,eax; mov edi,[eax]; mov ebx,[ecx+eax]; cmp edi,ebx; jne 005ACA96; inc edx; add eax,4; cmp edx,esi; jl 005ACA7D; pop edi; pop esi; mov al,1; pop ebx; ret 4. Failure path 005ACA96 pop edi/pop esi/xor al,al/pop ebx/ret 4. This is element-wise equality over [ecx+4], [ecx+8] compared to [edi+4], [edi+8], i.e. VectorClass operator== semantics, not a string or Windows file API operation.
- Call site 00595D5F: in routine 0x595ce0, bytes ff 50 08 at 0x595d5f decode to call dword ptr [eax+8]; eax loads the derived vptr 0x7ED94C, so the actual target is slot +8 = 0x5ACBE0, not 0x5ACA60. Push 0 and a computed pointer are the two stdcall args; al result gates storing esi into [ecx+eax*4].
- Call site 00595DC2: bytes ff 52 08 decode to call dword ptr [edx+8]; edx loads the same derived vptr 0x7ED94C, same target 0x5ACBE0, result gates the same indexed store.
- Target 005ACBE0 body begins push ebx / push ebp / mov ebp,[esp+0xc] / push esi / test ebp,ebp / push edi / mov esi,ecx / je 0x5ACC6A; at 0x5ACBF2 it writes byte [esi+0xc]=0, allocates with call 0x7C8E17 when the buffer argument is null, then writes byte [esi+0xc]=1 and copies elements. This is a mutating copy/assign operation over the vector object, consistent with a slot +8 assignment method and not with pure equality.
- RTTI type descriptors: 0082BAD0 name bytes decode to ?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@; 0082BA98 name bytes decode to ?$VectorClass@PAU_WIN32_FIND_DATAA@@. Collection 00805A28 back-pointer bytes contain d0ba8200; collection 008059C0 contains 98ba8200.

## Controls and conclusion
- Positive control: both symbols.json class records and raw vtable bytes independently agree on 005ACA60 at slot +4; the slot +8 bytes are independently raw 0x5ACBE0 and 0x5ACAA0 in the two vtables.
- Negative control: slot +0 differs (005AD480 vs 005AD430), so the two vtables are distinct; only slot +0 and +4 are shared, slot +8 is not.
- Conclusion: H1 narrow static verdict. The call [reg+8] in the random-map cache routine invokes 0x5ACBE0, the derived DynamicVectorClass<WIN32_FIND_DATAA*> slot +8 mutating copy/assign operation. 0x5ACA60 is a separate vector equality routine at slot +4 and is not the called target. Exact human-readable names are not in symbols.json; the operation labels are semantic inferences from byte bodies.
- Excluded: both vtables call the same slot +8 function; slot +8 targets FindFirstFileA/FindNextFileA or a string routine; slot +8 is 0x5ACA60.
- Missing for full naming: a debug symbol or codebase convention that labels 0x5ACBE0 and 0x5ACA60 explicitly; current evidence proves byte-level semantics and target identity but not literal symbol names.
