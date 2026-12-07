# S506-R506-A summary

Card: S506-R506-A. Scope: t628 local static forensic only. No game process was started and no injection was performed.

## 1. Identity of the binary

Path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Size: 4825360 bytes
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase: 0x400000
EntryPoint: 0x7cd80f
Sections: .text rva=0x1000 vsize=0x3df38d raw=0x1000/0x3e0000 chars=0x60000020; .rdata rva=0x3e1000 vsize=0x30074 raw=0x3e1000/0x31000 chars=0x40000040; .data rva=0x412000 vsize=0x367be4 raw=0x412000/0x6c000 chars=0xc0000040; .rsrc rva=0x77a000 vsize=0x18128 raw=0x47e000/0x19000 chars=0x40000040; .detour rva=0x793000 vsize=0x2718 raw=0x497000/0x3000 chars=0xc0000040.
Text VA span used for scanning: 0x401000, raw 0x1000, size 0x3e0000.

## 2. Anchor verification and negative controls

All eight anchors matched exactly, and no shifted or sentinel matches were found.

Address, expected bytes, exact, plus1, plus2:
0x4aef59, e8b99e3100, 1, 0, 0
0x4aef71, e8caf71e00, 1, 0, 0
0x4aef8b, c7460c00000000c7, 1, 0, 0
0x4aefaa, c7461001000000e8, 1, 0, 0
0x4aef92, c70604217e008b4c, 1, 0, 0
0x4aefb6, c70670207e008974, 1, 0, 0
0x4af277, 8b016a01ff108d8c, 1, 0, 0
0x4af27b, ff108d8c24840000, 1, 0, 0

deadbeef in .text: 0. deadbeef in whole file: 0. Anchor plus1 total: 0. Anchor plus2 total: 0.

## 3. Full text E8 census, two independent methods

Capstone lite disassembly in 64KB chunks and a pure byte rel32 scan were compared.

Target 0x69e740: capstone E8 count 13, byte E8 count 13, capstone only 0, byte only 0. E9 count 0 in both. The 13 inbound sites include 0x4aef71 and 0x4aeea0.
Target 0x7c8e17: capstone E8 count 2334, byte E8 count 2832, capstone only 0, byte only 200. E9 count 0 in both. The 200 byte-only hits are E8 opcodes inside instruction operands or misaligned byte sequences, not decoded call instructions; they are not counted as real inbound calls. The capstone inbound set includes 0x4aef59.
No E8 or E9 inside either function body points to the other function: both cross-reference counts are 0.

## 4. Callee function summary table

Two functions were decoded from their entry to their first actual ret instruction with detail, not by whole-section detail disassembly.

0x69e740:
Entry bytes 83ec6c568bf166833eff; first ret at 0x69e7cd (c20400); span 142 bytes; 43 detail instructions.
Prologue: sub esp,0x6c; push esi; mov esi,ecx; cmp word ptr [esi],-1; conditional branch to 0x69e79e; byte flag test at [esi+0x10]; reads [esi+8] into eax.
Direct calls: 0x69e75b to 0x4739f0, 0x69e764 to 0x4a3890, 0x69e788 to 0x43ae50, 0x69e799 to 0x431b80, 0x69e7a0 to 0x69e580.
Slot zero vtable writes inside the function: 0 (c7 00 imm32 pattern absent).
Return eax last definition: 0x69e7c8 add eax,ecx (data-derived pointer, not a fresh heap pointer).
No direct allocation-like call inside this function. Its writes to the incoming object are at [esi+0xc] and byte [esi+0x10] (0x69e76d and 0x69e770), not a vtable slot.

0x7c8e17:
Entry bytes 6a01ff742408e8200600005959c3; first ret at 0x7c8e24 (c3); span 14 bytes; 6 detail instructions.
Prologue: push 1; push dword ptr [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret.
Direct call: only 0x7c8e1d to 0x7c9442.
Slot zero vtable writes inside the function: 0.
Return eax last definition: call return from 0x7c9442.
Downstream evidence: 0x7c9442 calls 0x7c946e and 0x7d06e8; 0x7c946e contains push 9 and calls to 0x7cd9f5, 0x7cfb13 and 0x7cda56, which is an allocator style sequence. So 0x7c8e17 returns the result of a size- or kind-driven allocation or lookup helper, not a passthrough of its incoming pointer.

## 5. Same-object and alias determination

Call 0x4aef59 to 0x7c8e17 uses stack arguments only: the preceding 20 instructions write ecx, edx, ebx and [esp+offset] temporaries but do not place the caller object pointer ebx (defined at 0x4aef03 as [esp+0xd0]) into ecx or edx. After the call, 0x4aef5e moves eax into esi and tests it. That esi is then used at 0x4aef92, 0x4aefaa and 0x4aefb6 as the base of field and vtable writes. Therefore the esi object comes from 0x7c8e17 return, not from the 0x4aef59 input object alias.

Call 0x4aef71 to 0x69e740 is a this-call: 0x4aef6f sets ecx to ebx, the same caller object loaded at 0x4aef03. Its input is the caller object ebx, while 0x7c8e17 takes stack arguments. The two calls do not share an input source: one is ecx=ebx, the other uses stack temporaries. The 0x69e740 function modifies fields of its ecx object and returns a computed pointer via add eax,ecx; it does not return the same pointer as 0x7c8e17 in the static path.

Conclusion: H1 (same object alias) is rejected because neither callee returns its input pointer unchanged, their call arguments are not the same source, and no cross-reference links the two callees. H4 (pure static undecidability) is also rejected for these two bodies because both are small and fully decoded to ret. H3 (factory or lookup) has partial support for 0x7c8e17 because it delegates to a helper with an allocator loop and an indirect callback path, while 0x69e740 behaves as a field initializer on an existing object. H2 is the closest fit to the observed data: two different return objects, but with an important correction: neither callee itself writes a vtable to the returned object slot zero. The two vtable writes are performed by the caller at 0x4aef92 and 0x4aefb6 on the esi object from 0x7c8e17. The object associated with 0x69e740 return is placed at [esp+0x14] by 0x4aef7c and is a different pointer.

## 6. Field and virtual call correspondence table

Field writes on esi, where esi is defined by 0x4aef5e from the 0x7c8e17 return:
0x4aef8b c7460c00000000: mov dword ptr [esi+0xc],0. Target offset 0xc, immediate source 0.
0x4aefaa c7461001000000: mov dword ptr [esi+0x10],1. Target offset 0x10, immediate source 1.
0x4aef92 c70604217e00: mov dword ptr [esi],0x7e2104. Target offset 0, vtable value 0x7e2104.
0x4aefb6 c70670207e00: mov dword ptr [esi],0x7e2070. Target offset 0, vtable value 0x7e2070, later overwrites the earlier slot.

All four writes share base register esi and therefore belong to the same 0x7c8e17 returned object. They are not writes to the 0x69e740 returned object. The 0x69e740 return is stored at [esp+0x14] by 0x4aef7c mov dword ptr [esp+0x14],eax.

Stack slot 0x14 write ledger in 0x4aed70 to 0x4af2a0:
0x4aef7c mov [esp+0x14],eax, source last defined at 0x4aef52 mov eax,[eax+0xc], which is a field of the 0x69e7e0 result object used as input to 0x69e740.
0x4aefbc mov [esp+0x14],esi, source last defined at 0x4aef5e mov esi,eax, which is the 0x7c8e17 return.
0x4aefca mov [esp+0x14],0 on the null branch.
0x4aefee mov [esp+0x14],0 on the other early branch.

Virtual call at 0x4af277:
0x4af26e mov ecx,[esp+0x14]; 0x4af273 test ecx,ecx; 0x4af275 je 0x4af27d; 0x4af277 mov eax,[ecx]; 0x4af279 push 1; 0x4af27b call dword ptr [eax].
The object loaded into ecx is exactly the current value of [esp+0x14]. The only nonzero writers of that slot are 0x4aef7c (0x69e740 return path) and 0x4aefbc (0x7c8e17 return path). The slot is overwritten before use, so the virtual call target comes from whichever write dominates on the runtime path.

Reachability inside the straight line plus local branch CFG: both vtable sites 0x4aef92 and 0x4aefb6 can reach 0x4af277 (50 and 41 hops). But reachability alone is not identity: the slot write at 0x4aefbc places the esi object into [esp+0x14] after the vtable writes, so on that branch the virtual call reads the vtable written at 0x4aefb6. On the 0x4aef7c branch, [esp+0x14] holds the 0x69e740 derived pointer, whose slot zero vtable was not written by either callee in this static window; its vtable would have to be inherited from the object initialized by 0x69e7e0 and 0x69e740.

Thus a static correspondence exists only for the 0x4aefbc branch: 0x7c8e17 return equals esi, esi slot zero becomes 0x7e2070 at 0x4aefb6, esi is copied into [esp+0x14] at 0x4aefbc, then 0x4af26e loads [esp+0x14] into ecx and 0x4af277 loads that slot zero. For the 0x4aef7c branch, no vtable write to that object's slot zero appears in 0x69e740 or in the caller region, so the virtual call target is not statically fixed from these writes.

## 7. Hypothesis verdict

H1 same object alias: rejected. Neither callee returns its input pointer; arguments differ; no cross-reference between callees.
H2 separate objects: partially confirmed with correction. Two different return paths exist and their consumers differ. Vtable writes are in the caller on the 0x7c8e17 object, not inside the callees. The 0x69e740 object's slot zero vtable is not written by the callee itself.
H3 factory or lookup: partially supported for 0x7c8e17, which calls an allocator style helper chain 0x7c9442 to 0x7c946e to 0x7cd9f5 and 0x7cfb13 and 0x7cda56. 0x69e740 is closer to an initializer or field updater on an existing object.
H4 statically undecidable: rejected for the two small function bodies, but retained for the runtime vtable landing point because the virtual call target is data loaded from memory.

The best consolidated verdict is H2 plus H3: two distinct objects, with 0x7c8e17 producing an allocated or factory result and 0x69e740 modifying an existing object and returning a computed pointer. The vtable correspondence is branch dependent and only the 0x4aefbc to 0x7e2070 to 0x4af277 chain is fully supported by these static writes.

## 8. Self tests

Positive controls: caller vtable writes 2, E8 inbound total 2347, field writes 4, reachable vtable sites 2, allocation-like calls 3. All nonzero.
Negative controls: anchor plus1 hits 0, anchor plus2 hits 0, deadbeef hits 0. All zero.
Both positive and negative self tests pass.

## 9. Still missing evidence for win-main

Runtime pointer identity: whether 0x7c8e17 and 0x69e740 ever return the same pointer in a live call, and which branch reaches 0x4af277 first.
Virtual call landing point: the actual function pointer stored at 0x7e2070 and 0x7e2104 at runtime, and which one is loaded at 0x4af277 in the observed path.
Allocator helper semantics: whether 0x7cd9f5, 0x7cfb13 and 0x7cda56 are new, malloc, or a custom pool, and whether 0x7c9442 can return a cached singleton.
Dynamic writes to slot zero of the 0x69e740 returned object, if any, outside the 0x4aed70 to 0x4af2a0 window.

## 10. Artifacts

forensic.py: the single one-shot forensic script.
evidence.json: structured evidence exported by that script.
raw_results.json: full raw result structure.
run_log.txt: full console output of the final run.
probe_log.txt, probe2_log.txt, probe3_log.txt, probe4_log.txt, probe5_log.txt: targeted follow-up decoding logs used to inspect callee bodies and verify bytes.
