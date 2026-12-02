# R293U Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere in scripts or evidence files. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293u/cardB. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: Inside gamemd.exe, function 0x59d510 contains two adjacent +0x38 reads near 0x59e2ea: 8b4c1138 (mov ecx,[ecx+edx+0x38], an indexed/base-plus-index form) and 8b4838 (mov ecx,[eax+0x38], a scalar base form) followed by 3bcf and a conditional jump. Determine the exact semantic difference between these two forms: what are the base register, index register, scale, and displacement for each, where do ecx and edx come from within the function, and does the indexed form implement an array/element access (with edx as an element index) or merely an alternate addressing mode for the same field? Compare with the strict scalar +0x38 vptr null-check pattern at 0x490556 and 0x5f1966.

Discriminating observations: full instruction listing of function 0x59d510 from measured entry to first ret (at most 1100 lines; if longer emit first 40, last 40, and 0x59e2c0..0x59e330 full window to a separate file). Trace ecx and edx backwards from 0x59e2ea to their last writes within the function, with exact address, bytes, mnemonic, operands, and classification (entry parameter, load from constant displacement, call return, lea, arithmetic result, or undecidable). Determine whether edx is modified in a loop or is a constant small integer in this region. For both the indexed form at 0x59e2ea and the scalar form at 0x59e2f2, report the following instructions through the next conditional jump and merge, including whether an indirect ff /2 call through the pointee vptr occurs. Count, across the whole TSV, strict-form sequences where instruction 1 is any mov r32,[base+index*scale+0x38] with a nonzero index register (SIB form) and instruction 2 is cmp/test with zero register and instruction 3 is a conditional jump, and contrast with the scalar-only count. Report addresses and bytes of every match.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify expected EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently for each quoted address. Never trust prior-round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly. If a broad scan is needed, stream in chunks no larger than 64KB and release objects.

Output: cardB.py and cardB.txt under the cardB directory. cardB.txt must contain:

E1 EXE SHA256, image base, insn.tsv row count, ascending address assertion, symbols.json class count and vtable_va count, expected-hash confirmation.

E2 Function 0x59d510 boundary: nearest preceding ret plus alignment nops to entry, first ret after 0x59e2f2, total instruction count. Quote raw and TSV bytes at 0x59e2ea and 0x59e2f2.

E3 Register trace at 0x59e2ea: for ecx and edx at that instruction, emit the last write before it with address, bytes, mnemonic, operands, and classification; if edx came from a mov with immediate, quote the bytes and value. Repeat for ecx at 0x59e2f2.

E4 Branch semantics: emit the instruction sequences from 0x59e2ea through the next conditional jump and from 0x59e2f2 through the next conditional jump, with taken target and fall-through behavior, and state whether an indirect call occurs on either side. Quote raw PE bytes for all quoted addresses in these sequences.

E5 Whole-TSV census: strict-form sequences with a SIB +0x38 load (nonzero index) followed by cmp/test with zero and a conditional jump; report count and all matching addresses/bytes. Separately report the scalar-only 8b4e38 count for comparison. State whether the indexed form is unique in the corpus or has siblings.

E6 Positive controls: raw bytes 0x59e2ea = 8b4c1138, 0x59e2f2 = 8b48383bcf, 0x490556 = 8b4e383bcf7406; symbols.json 0x7eed20 exists; 0x59e2e8 xor edi,edi measured. Negative controls: zero unconditional direct calls inside 0x59e2c0..0x59e330; zero vtable_va immediate stores inside 0x59d510; zero claims about runtime addresses or dynamic types.

E7 Conclusion: classify indexed vs scalar form as (a) same field accessed with different addressing, (b) array/element stride access, or (c) undecidable; give the decisive static evidence and what additional evidence would be required to distinguish. Do not assert heap addresses or runtime dynamic types.

Add a SELF-CHECK section with at least 25 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardB.py once, report its PASS and FAIL counts in the final response.
