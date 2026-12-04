# R297 Static Binary Evidence

## Question and discriminators

Question A: do the three decoded call sites to comparator 0x7d0f45 share one guarded caller body?
Discriminator: one ret-bounded enclosing function with a common pre-call branch favors H1; distinct entries/branches/immediates favor H2.

Question B: do globals 0xB78B94, 0xB78B98 and 0xB78B9C belong to one creation/cleanup/free lifecycle body?
Discriminator: exact decoded accesses and ret-bounded body membership; one shared body favors H1, distributed bodies favor H2.

## Binary and provenance

Binary: ra2bench/gamemd.exe, PE32, ImageBase 0x400000, Machine 0x14C. Section .text RVA 0x1000, virtual size 0x3DFE45, raw size 0x3E0000 at file offset 0x1000. Section .data RVA 0x411000, virtual size 0x367884, raw size 0x6C000 at file offset 0x411000. The three global VAs map to .data RVA 0x778B94, 0x778B98 and 0x778B9C; all are beyond .data raw size, i.e. BSS-tail addresses with no file-backed bytes.

## Result A: comparator callers are distinct guards

Exact E8 direct-call census to 0x7d0f45 over the entire .text byte range gives exactly three sources: 0x7c9745 (bytes e8fb770000), 0x7daaba (e88664ffff), 0x7daae2 (e85e64ffff). No fourth source exists.

Decoded from claimed function entries to the call sites:
- entry 0x7c9705 to call 0x7c9745: last conditional branch before the call is jae 0x7c9733 at 0x7c9733; intervening call 0x7d107d at 0x7c9736; argument template add esi,4 and add eax,0x10.
- entry 0x7daa39 to call 0x7daaba: last conditional branch before the call is je 0x7daaa4 at 0x7daaa4, with the call at 0x7daaba after a short jmp chain; argument template add edi,4 and shl eax,2.
- entry 0x7daa39 to call 0x7daae2: last conditional branch before the call is jge 0x7daad5 at 0x7daad5; argument template neg esi and lea eax,[esi*4+8].

Thus two distinct enclosing entries and three distinct pre-call gates are present. The latter two calls are in one function body but different branch arms separated by the 0x7daac0 call-result test. Verdict A: H2, shared-gate hypothesis rejected.

Controls: positive control 0x7cfbdf decodes as call 0x7cfe1c; negative control 0x7daab5 decodes as add dl, byte ptr [eax-1], first byte 0x02, not E8.

## Result B: distributed global references

Raw LE32 hit census over .text: 0xB78B94 has 16, 0xB78B98 has 13, 0xB78B9C has 17; negative control 0xB78B9D has 0. PE32 has no RIP-relative addressing, so accesses are absolute disp32 or moffs forms such as A1, A3, 8B 15, 89 05, 3B 1D, FF 35, 83 3D.

Anchor-based decoding confirms all 46 raw hits are code references. They are distributed over 15 distinct ret/int3-bounded bodies. This rejects H1 (one lifecycle body). Verdict B: H2, distributed references. The bodies include creation/cleanup/free-like operations such as mov to global, and dword ptr global,0, dec and inc, but no single body accesses all three globals in the sampled raw-hit set. Static-only conclusion; no runtime value or object-type claim is made.

## Auditing and counting correction

Free executors: task 1678 (10 turns, 93 s) delivered card_a_result.md; task 1679 (12 turns, 356 s) delivered card_b_result.md; both requested 80 turns, no OVERTIME. Auditor: task 1680 (13 turns, 238 s) delivered audit_result.md, no OVERTIME. All used magpie-anthropic/work/cn:hy4flash-free.

Rule-D lead recompute confirms:
- 3/3 exact E8 sources to comparator, 3/3 last branch identities, 1/1 positive and 1/1 negative control.
- raw LE32 16/13/17 and negative 0; .data BSS-tail placement for all three globals.
- 46/46 code references, 15 distinct ret-bounded bodies, H1 rejected.
- sha256 of card_a_result.md: 378a0e65901fba8a56c444d31eddfdd7489e71c17f8ed65e4724263404f13269
- sha256 of card_b_result.md: cfc0e900b36aea0b6cb364a481c6429eb8bd2c11b864a22ecd5c37d99ac59d8c

Discrepancy found and excluded: executor B reported 1,394,186 decoded linear instructions; lead naive linear sweep stalls at 155,215 instructions and a chunked resync sweep gives 1,323,451. Auditor independently found 1,394,120 with 66 resync events. The instruction total is statistics-dependent and is NOT an accepted fact. It does not affect the 16/13/17 reference counts, the 46 code-reference classification, the 15-body count, or either verdict.

## Safety

No gamemd.exe launch, no dynamic sampling, no whole-.text detail disassembly, no CR invariant or FACT_INDEX/gate modification, no meta-audit topics, no orphan process.
