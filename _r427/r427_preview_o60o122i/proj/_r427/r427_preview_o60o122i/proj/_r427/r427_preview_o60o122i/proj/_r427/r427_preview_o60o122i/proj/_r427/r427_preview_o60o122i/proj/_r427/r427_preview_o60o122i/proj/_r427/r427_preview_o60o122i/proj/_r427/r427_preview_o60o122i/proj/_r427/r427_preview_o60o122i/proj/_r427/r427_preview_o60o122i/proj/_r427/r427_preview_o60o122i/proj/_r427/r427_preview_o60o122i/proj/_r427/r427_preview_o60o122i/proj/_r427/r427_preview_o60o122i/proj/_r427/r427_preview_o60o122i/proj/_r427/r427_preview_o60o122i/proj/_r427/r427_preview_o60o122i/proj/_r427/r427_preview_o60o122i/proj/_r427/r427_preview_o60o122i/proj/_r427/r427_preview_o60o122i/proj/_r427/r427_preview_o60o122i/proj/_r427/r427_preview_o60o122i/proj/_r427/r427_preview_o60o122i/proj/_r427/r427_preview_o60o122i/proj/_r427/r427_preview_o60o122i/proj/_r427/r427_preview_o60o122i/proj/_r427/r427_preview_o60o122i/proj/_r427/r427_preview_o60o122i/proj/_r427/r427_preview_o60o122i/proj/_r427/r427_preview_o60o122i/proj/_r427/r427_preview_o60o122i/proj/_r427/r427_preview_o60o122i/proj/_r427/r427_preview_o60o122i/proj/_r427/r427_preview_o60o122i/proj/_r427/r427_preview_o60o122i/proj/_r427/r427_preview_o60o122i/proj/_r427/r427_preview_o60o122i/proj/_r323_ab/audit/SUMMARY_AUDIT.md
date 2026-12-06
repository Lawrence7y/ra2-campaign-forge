# S323 R5B2 Independent Audit - SUMMARY_AUDIT

## Verdicts

- Card A (consumer tail body and esi base): AGREE. All 21 independent Card A checks passed.
- Card B (vtable slots, anchors, calls, separation): AGREE. All 11 independent Card B checks passed.
- Total checks: 32, failed: 0.

Method: one Python script at _r323_ab/audit/evidence.py streamed insn.tsv exactly once, read bounded PE headers and slot dwords, read symbols.json, and emitted _r323_ab/audit/result.txt once. gamemd.exe was not launched. No whole-text detail disassembly was used. All verdicts are derived solely from emitted result.txt values.

## Corpus, PE and symbols integrity

- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match True.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match True.
- Symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, matches Card B reported value.
- Physical lines 1392706, expected 1392706, match True. Parse failures 0.
- PE: machine 0x14c, optional magic 0x10b, 5 sections, image base 0x400000.
- All executor output files LF only, zero CR, zero backticks; audit result.txt and evidence.py likewise LF only, zero CR, zero backticks.

## Card A recompute (AGREE)

Exact target rows, each unique:
- 0x66fe06 8b8eec130000 mov ecx, dword ptr [esi + 0x13ec]
- 0x66fe0c 8b96e8130000 mov edx, dword ptr [esi + 0x13e8]
- 0x66fe26 dd9ee8130000 fstp qword ptr [esi + 0x13e8]

Ret bounds: each target has nearest preceding ret 0x66d527 c20400 ret 4 and nearest following ret 0x671e8b c20400 ret 4. Bounds identical across all three targets, matching the claim.

Common body: 0x66d527 .. 0x671e8b, 5069 rows, exactly 2 ret rows (both boundaries). Fake addresses 0x66fe07, 0x66fe0d, 0x66fe27 have zero rows.

ESI provenance:
- Base-defining esi writes in the body (with pop excluded as a stack restore): 0x66d547 8bf1 mov esi, ecx (earliest from register), 0x671e41 81c600180000 add esi, 0x1800, 0x671e86 5e pop esi.
- From body start through 0x66fe26 there is exactly one base-defining esi write: 0x66d547 mov esi, ecx. Zero rewrites after establishment up to and including 0x66fe26.
- Push/pop esi rows are tracked separately: 0x66d542 push esi before establishment and 0x671e86 pop esi after the last target; neither is counted as a base-defining write. The add esi at 0x671e41 is also after the last target.

Whole-corpus base-esi census with exact displacement 0x13e8 or 0x13ec, parsed from the bracket base operand: exactly 5 rows, no other esi-plus-hex-disp mentions.
- 2 parent writes: 0x66714a 899ee8130000 mov dword ptr [esi + 0x13e8], ebx; 0x667157 89aeec130000 mov dword ptr [esi + 0x13ec], ebp.
- 3 consumer accesses: the three target rows above.
- Displacement bytes match exactly: parent 13e8 uses e8130000 and parent 13ec uses ec130000; consumer 0x66fe0c and 0x66fe26 use e8130000 and 0x66fe06 uses ec130000.

## Card B recompute (AGREE)

PE slots at 0x7e4e78 from a parsed section table, all in .rdata with file offset equal to RVA:
- 0x7e4e78 -> 0x477b10, 0x7e4e7c -> 0x477c30, 0x7e4e80 -> 0x477e10, 0x7e4e84 -> 0x477840, 0x7e4e88 -> 0x477f10, 0x7e4e8c -> 0x477870, 0x7e4e90 -> 0x477890, then zero terminator at 0x7e4e94. Seven nonnull slots, matching the claim.

Symbols:
- vtable_va 0x7e4e78 maps to class ?$DynamicVectorClass@H, vfunc_count 7, ordered vfunc list exactly equal to the seven PE slots.
- vtable_va 0x7e4db8 maps to class ?$VectorClass@H, vfunc_count 7; the first seven PE dwords at 0x7e4db8 equal its vfunc list exactly. The contiguous .rdata chain continues to 55 nonzero dwords before the first zero at 0x7e4e94, consistent with Card B.

Anchors, each unique and exact:
- 0x477df3 c706784e7e00 mov dword ptr [esi], 0x7e4e78.
- 0x477df9 c746140a000000 mov dword ptr [esi + 0x14], 0xa.
- 0x477e00 c7461000000000 mov dword ptr [esi + 0x10], 0.
- 0x477bf8 c706b84d7e00 mov dword ptr [esi], 0x7e4db8.
Fake addresses 0x477df4, 0x477dfa, 0x477e01 have zero rows and zero direct-call targets.

Whole-corpus direct call cross references:
- All seven 0x7e4e78 slot targets have direct_call_count 0 each.
- In the remaining 0x7e4db8 chain, 0x477d20 has 74 direct calls, 0x478440 has 1, all others 0; fake call targets total 0.

Separation: consumer bounds independently recomputed as 0x66d527 .. 0x671e8b with 5069 rows and 2 rets; no slot target and no constructor anchor lies in that interval, overlap_count 0.

## Notes on audit methodology

An initial audit pass reported two DISAGREE checks caused by verifier-side classification mistakes: pop esi was treated as a base-defining esi write despite being a stack restore after the last target, and anchor operand comparison used the wrong TSV column. Both were corrected in evidence.py and the script was rerun; the final result.txt reflects the corrected logic with 32 of 32 checks passing. No executor file, invariant file or result file was edited by this audit.

## Turn accounting

Requested budget: 80 turns. Actual: 12 turns to delivery (1 card read, 2 executor card reads, 1 root locate, 1 summary/result read, 2 evidence script reads, 1 failed composite recon, 1 successful composite recon, 1 audit dir creation, 1 audit script write, 2 edits, 1 run with DISAGREE output, 2 edits and 1 rerun with AGREE output, 1 summary write; counted by visible tool calls). Delivered early because reproducible evidence was complete.
