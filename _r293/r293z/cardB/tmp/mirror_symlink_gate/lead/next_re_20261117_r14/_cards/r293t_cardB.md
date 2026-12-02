# R293T Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere in scripts or evidence files. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293t/cardB. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 80 turns and deliver as soon as the result is reproducible.

Question: At the strict +0x38 vptr-form site 0x490556 the comparison instruction is 3bcf (cmp ecx,edi), whereas at 0x5d7f56 it is 85c9 (test ecx,ecx) and at 0x5f1966 it is 3bcf as well. Where do the two compared registers come from in each function, and does the comparison implement a this->member versus parameter null check, a member-to-member comparison, or something else?

Discriminating observations: trace ecx and edi backwards from the comparison instruction to their last writes within the containing function; classify each source as function entry parameter (callee-saved or rcx-based this), a load from a constant displacement of a base register, a call return value, a lea, or an undecidable propagation across a call. Give exact address, bytes, mnemonic and operands for each source instruction. Report the displacement of any memory load feeding the comparison and whether it is +0x38. Report the branch target and what happens on each side: is there an indirect call through the first dword of the +0x38 pointee, a return, or a skip? Cross-check the same trace pattern at the reference site 0x5d5d59 (3bcb, cmp ecx,ebx) as a positive control.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Verify expected EXE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Compute raw PE bytes independently for each quoted address. Never trust prior-round conclusions without measuring them. Use md.disasm_lite for any wide scan; open capstone detail only on individual hit addresses, never across the whole .text segment. Never materialize a 4MB md.detail=True disassembly. If a broad scan is needed, stream in chunks no larger than 64KB and release objects.

Output: cardB.py and cardB.txt under the cardB directory. cardB.txt must contain:

E1 EXE SHA256, image base, insn.tsv row count, ascending address assertion, symbols.json class count and vtable_va count, expected-hash confirmation.

E2 For each of the four sites 0x490556, 0x5d7f56, 0x5f1966, 0x5d5d59: quote the three strict-form instruction bytes from TSV and from raw PE bytes, and give the containing function entry, first ret after the site, and instruction count.

E3 For each site: identify the register holding [reg+0x38] at the first instruction and the register compared at the second instruction. Trace both backwards within the function listing to their last write before the site. Emit address, bytes, mnemonic, operands and classification for each source. If a register is written by a call return (eax) or by an instruction before function entry, say so explicitly.

E4 For each site: give the second instruction bytes, the conditional jump target, and the instruction sequence on the fall-through and taken side up to the next merge, ret, or eight instructions. State whether an indirect call ff /2 through the pointee occurs on one side.

E5 Statistical claim: count, across the whole TSV, how often each of the exact three-byte second-instruction forms 3bcf, 85c9, 3bcb appears immediately after a mov r32,[r32+0x38] instruction in listing order. Report each count and the addresses of the four strict sites. Do not count relaxations.

E6 Positive controls: raw bytes at 0x490556 = 8b4e38 3bcf 7406; raw bytes at 0x5d7f56 = 8b4e38 85c9 7406; raw bytes at 0x5f1966 = 8b4e38 3bcf 7409; raw bytes at 0x5d5d59 = 8b4e38 3bcb 7406; symbols.json contains 0x7eed20 as a vtable_va. Negative controls: zero occurrences of 85c9 as second instruction at 0x490556 and 0x5f1966; zero vtable-immediate store at displacement 0 in the 0x490490 function unless quoted; the byte immediately before 0x490556 is not the start of an unrelated instruction boundary unless proven.

E7 Conclusion: for each site, classify the comparison as member-vs-parameter null check, member-vs-member comparison, self-null check, or undecidable. State which conclusions are static-only and which require runtime. Do not assert heap addresses or runtime dynamic types.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks. After writing the two files, run cardB.py once, report its PASS and FAIL counts in the final response.
