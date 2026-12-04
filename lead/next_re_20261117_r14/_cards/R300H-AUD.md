# R300H Audit - independent recompute of allocator wrapper and failure path

You are a HY4 Flash Free auditor on t628. Requested budget: 80 turns. Do not trust executor summaries. Start from raw PE, decoded TSV and prior evidence only. Deliver once all checks are reproduced. All output files must be LF only, zero CR and zero backticks.

Claim set to refute or confirm:
C1: the first-ret body of 0x7c9430 begins with push dword ptr [0xb782c4], its exact raw PE window starts ff35c482b700, and it contains a call or jump to helper 0x7c9442 whose first instruction is cmp dword ptr [esp + 4], -0x20.
C2: a whole-corpus exact raw-rel32 E8 in-edge census for 0x7c9430 reproduces the executor count exactly, fake entry 0x7c9431 has zero in-edges, and the caller bodies are heterogeneous with respect to operand hits on 0xb782c4, 0xb78230, 0xb78bc0 and 0xb78bbc.
C3: the first-ret body of 0x7cd917 begins with cmp dword ptr [0xb78230], 1, its exact raw PE window starts 833d3082b70001, and the strict body contains no data write to 0xb78bc0, 0xb78bbc, 0xb78b94 or 0xb78b98.
C4: the slot 0x87c2a0 is a raw-backed .data location, is absent from the PE import thunk table, has exactly the corpus-wide operand hits reported by the executor, and fake slot 0x87c2a1 has zero exact operand hits.
C5: the whole-corpus raw-rel32 E8 in-edge census for 0x7cd917 reproduces the executor count, fake entry 0x7cd918 has zero in-edges, and each real caller lies in a ret-bounded body whose decoded rows can be enumerated.

Materials:
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
Prior evidence /home/t628/projects/ra2-campaign-forge/_r300g/EVIDENCE_R300G.md is a clue only.

Method: one Python script at /home/t628/projects/ra2-campaign-forge/_r300h/audit/audit.py performing one streaming TSV pass plus bounded PE reads, output /home/t628/projects/ra2-campaign-forge/_r300h/audit/audit_out.txt. For each of C1 through C5 print PASS or REFUTED with exact rows, raw bytes and counts behind the verdict. Print PE hash, TSV hash, row count, output CR count and output backtick count. Positive controls: raw windows at 0x7c9430, 0x7c9442 and 0x7cd917 contain the expected little-endian byte sequences; a known E8 call from an executor-reported source address decodes to 0x7c9430. Negative controls: fake entries 0x7c9431 and 0x7cd918 zero E8 in-edges and fake operand tokens 0xb782c5 and 0x87c2a1 zero exact hits. No gamemd launch, no whole-text detail disassembly, no runtime claim, no gate or FACT_INDEX edit.
