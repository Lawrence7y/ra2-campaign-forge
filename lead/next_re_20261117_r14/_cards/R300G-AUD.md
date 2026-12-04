# R300G Audit - independent recompute of adjacent body and wrapper callers

You are a HY4 Flash Free auditor on t628. Requested budget: 80 turns. Do not trust executor summaries. Start from raw PE, decoded TSV and prior evidence only. Deliver once all checks are reproduced. All output files must be LF only, zero CR and zero backticks.

Claim set to refute or confirm:
C1: the adjacent body from 0x7c979c through the ret at 0x7c97ca stores the eax returned by the call at 0x7c97a1 into 0xb78bc0 at 0x7c97a9, tests that same eax at 0x7c97a6, gates the branch at 0x7c97ae, and mirrors the global into 0xb78bbc at 0x7c97c5.
C2: the branch at 0x7c97ae is nonzero-only: eax zero falls through to the call at 0x7c97b2 and then reloads 0xb78bc0, while eax nonzero jumps to 0x7c97bd and dereferences the reloaded global with and dword ptr [eax],0.
C3: the raw PE bytes at 0x7c97a1 and 0x7c97b2 decode to 0x7c9430 and 0x7cd917 respectively, and the first-ret bodies of those two callees contain no unconditional store of their return value into 0xb78bc0 or 0xb78bbc.
C4: an exact raw-rel32 E8 in-edge census for 0x7c979c finds zero call sites, and fake entry 0x7c979d also zero; all four wrapper entries 0x7cbddc, 0x7cbded, 0x7cbdfe and 0x7cbe0d retain raw-rel32 in-edge counts 8, 3, 0, 0.
C5: the 11 live wrapper call sites lie in distinct ret-bounded caller bodies and none of those 11 bodies contains an exact operand token for 0xb78bc0, 0xb78bbc, 0xb78b94 or 0xb78b98.

Materials:
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
Prior evidence /home/t628/projects/ra2-campaign-forge/_r300fn/EVIDENCE_R300FN.md is a clue only.

Method: one Python script at /home/t628/projects/ra2-campaign-forge/_r300g/audit/audit.py performing one streaming TSV pass plus bounded PE reads, output /home/t628/projects/ra2-campaign-forge/_r300g/audit/audit_out.txt. For each of C1 through C5 print PASS or REFUTED with exact rows, raw bytes and counts behind the verdict. Print PE hash, TSV hash, row count, output CR count and output backtick count. Positive controls: raw windows at 0x7c97a9, 0x7c97b7, 0x7c97c0 and 0x7c97c5 contain the little-endian dwords b7 8b c0 00 or b7 8b bc 00 as appropriate; the known call at 0x7cbde4 decodes to 0x7cbe1c. Negative controls: fake entry 0x7c979d zero E8 in-edges and fake global 0xb78bc1 zero exact operand hits. No gamemd launch, no whole-text detail disassembly, no runtime claim, no gate or FACT_INDEX edit.
