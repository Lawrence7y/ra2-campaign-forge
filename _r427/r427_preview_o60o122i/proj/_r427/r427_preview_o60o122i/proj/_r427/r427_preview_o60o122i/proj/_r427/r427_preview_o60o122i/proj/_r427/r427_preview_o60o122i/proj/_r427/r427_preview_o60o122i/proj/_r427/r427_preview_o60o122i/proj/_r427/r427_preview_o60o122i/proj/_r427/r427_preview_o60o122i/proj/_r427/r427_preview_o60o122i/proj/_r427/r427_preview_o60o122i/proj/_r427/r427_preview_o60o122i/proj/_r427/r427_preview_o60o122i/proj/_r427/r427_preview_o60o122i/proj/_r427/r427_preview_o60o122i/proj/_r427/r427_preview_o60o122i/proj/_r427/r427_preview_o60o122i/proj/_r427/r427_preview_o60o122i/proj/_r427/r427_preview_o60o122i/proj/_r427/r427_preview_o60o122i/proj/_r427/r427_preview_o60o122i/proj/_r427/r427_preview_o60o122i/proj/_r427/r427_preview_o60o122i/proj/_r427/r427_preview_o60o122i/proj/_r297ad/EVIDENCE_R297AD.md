# R297AD Static Binary Evidence - vtable installer construction topology and 0x7d3374 producer check

## Questions and discriminators

Question A: in vtable installer body 0x6cfe20-0x6d024d, does the code construct one object through one allocation-free this-rooted initialization chain, or multiple objects through multiple allocations or interleaved vtable chains? H1 one non-allocator call and all three vt-stores on one THIS root; H2 two or more allocations or interleaved object bases.

Question B: does the 0x7d3374 body act as a producer feeding allocator or vtable-constructor inputs into installer 0x6cfe20-0x6d024d? H1 direct edge into installer, shared vtable write, or global written by producer and read by installer; H2 none of these.

## Provenance

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows. Static only; no gamemd launch, no whole-.text detail disassembly, no gate or FACT_INDEX edit, no meta-audit topic.

## Result A: H1 one this-rooted construction

Ret-bounded body 0x6cfe20-0x6d024d has 389 TSV rows. Three vt-stores: 0x6cfe3c raw c707bc1f7e00 mov dword ptr [edi], 0x7e1fbc; 0x6cfe6e raw c707acdf7e00 mov dword ptr [edi], 0x7edfac; 0x6cfe86 raw c706b4df7e00 mov dword ptr [esi], 0x7edfb4. Base provenance from TSV: 0x6cfe24 mov esi, ecx; 0x6cfe30 lea edi, [esi+0x5518]. No intervening write to esi or edi between stores. Destination roots are THIS+0x5518, THIS+0x5518 and THIS+0x0. The body has exactly three direct E8 calls: 0x6cfe2b to 0x6a4e60, 0x6cfe42 to 0x4a2350, and 0x6d0241 to 0x637060; none is an import thunk and the target windows contain no allocator import references. The first call passes this in ecx and its eax result is not used before the stores. Zero allocator calls. Verdict H1: one multiply-inherited instance under construction with two vptr slots at THIS+0x5518 and THIS+0x0 and in-place vptr progression at the first slot, not multiple objects or interleaved initialization.

## Result B: H2 0x7d3374 body is not an installer producer

The body containing 0x7d3374 has 54 TSV rows from 0x7d3374 to sole ret at 0x7d33fc, 137 bytes counting the ret-exclusive trailing instruction at 0x7d33fd as card B prose boundary. First byte 0x53 push ebx and ret byte 0xc3 confirmed from PE. Call inventory: direct E8 at 0x7d33a5 to 0x7cd9f5, 0x7d33ab to 0x7cfb13, 0x7d33b4 to 0x7cda56, 0x7d33df to 0x7d06e8, 0x7d33ef to 0x7d75e0, plus indirect FF15 at 0x7d33c9 to dword ptr [0x7e1278]. Zero decoded E8 or E9 edges into installer 0x6cfe20-0x6d024d. Zero vtable literal hits and zero writes to globals 0xb78b94, 0xb78b98 and 0xb78b9c in the body. The only tracked-global reference is a read at 0x7d33c3 push dword ptr [0xb78b9c]; callee 0x7cfb13 reads 0xb78b94 and 0xb78b98 but writes neither. The installer reads 0xa8ed84 and 0x8427cc and none of the three globals. Verdict H2: no producer path under the stated discriminator.

## Recomputation and audit

Free executor 1697 succeeded in 8 turns and 172 seconds, no OVERTIME. Free executor 1696 succeeded in 8 turns; its first dispatch used a wrong nested card path but the delivered work matched Card B scope and was accepted after hash and content verification. Free auditor 1698 succeeded in 9 turns and 137 seconds, no OVERTIME, verdict CONFIRMED 52/52. Lead rule-D script _r297ad/lead/lead_ruleD.py reads raw PE bytes and TSV only and reports 49/49 PASS in _r297ad/lead/lead_ruleD.txt. Card A sha256 1e106531ad3852c36df14f3942283b745c50b03926e92145a918770a4389c73a. Card B sha256 f168bd3b15af9cb1ff95de1182e438bbc95d32a045f533ebefab8b9800c96a75. Audit sha256 c2def92dfdc306de3051e5a2ee04770306efce4c6be6363f06bb94fafbb8a1d9.

Lead corrected two prose-bookkeeping issues without changing verdicts: Card B body end is written as 0x7d33fd while the sole ret is at 0x7d33fc and 0x7d33fd holds xor eax,eax as a je target, so the 54-row and 137-byte counts are correct only with the ret-exclusive tail convention; Card A raw VT-store op strings include the full destination, not just the constant. Auditor independently confirmed 52/52 including the 137-byte body size.

## Controls

Positive control 0x40100a bytes e8f1600000 decodes to call 0x407100. Negative control 0x6d024e byte 0x8b is not c3. Anchors 0x6cfe19 c3 and 0x6d024d c3. Global LE32 counts 16/13/17 and negative control 0xb78b9d count 0. All controls PASS.

## Safety

No gamemd launch, no dynamic sampling, no whole-.text detail disassembly, no CR invariant or FACT_INDEX change, no meta-audit topic, no orphan forensic process. Tasks 1695 and 1696 were dispatched first with a wrong nested card path; 1695 was cancelled and 1696 succeeded with in-scope content. Task 1697 with the corrected path succeeded and no duplicate execution remained.
