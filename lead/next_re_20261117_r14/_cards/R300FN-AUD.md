# R300FN Audit - independent check of global-reference and caller-body claims

You are a HY4 Flash Free auditor on t628. Requested budget: 80 turns. Do not trust the executor summaries. Start from the raw PE, decoded TSV and the two result files only. Deliver once all checks are reproduced. All output files must be LF only, zero CR and zero backticks.

Claim set to refute or confirm:
C1: exact operand-token census finds 0xb78bc0 and 0xb78bbc only inside the 0x7c970c and 0x7cbe1c helper family, with no outside writer.
C2: fake addresses 0xb78bc1 and 0xb78bbd have zero exact operand hits in the corpus.
C3: each exact E8 call site to the four wrappers 0x7cbddc, 0x7cbded, 0x7cbdfe and 0x7cbe0d recomputes from raw rel32 bytes to the claimed entry, and fake entries 0x7cbddd, 0x7cbdee, 0x7cbdff and 0x7cbe0e have zero exact E8 in-edges.
C4: caller bodies of the four wrappers do not write 0xb78bc0 or 0xb78bbc and do not contain absolute stores of code-pointer immediates into those globals.
C5: the third pushed argument is [esp+0xc] for the first two wrappers and immediate 0 for the last two wrappers, as recorded in prior evidence.

Materials:
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
Executor results /home/t628/projects/ra2-campaign-forge/_r300fn/cardA/result.txt and /home/t628/projects/ra2-campaign-forge/_r300fn/cardB/result.txt are claims only.

Method: one Python script at /home/t628/projects/ra2-campaign-forge/_r300fn/audit/audit.py performing one streaming TSV pass and bounded PE reads, output /home/t628/projects/ra2-campaign-forge/_r300fn/audit/audit_out.txt. For each of C1 through C5 print PASS or REFUTED with the exact rows and raw bytes behind the verdict. Print PE hash, TSV hash, row count, output CR count and output backtick count. No gamemd launch, no whole-text detail disassembly, no runtime claim, no gate or FACT_INDEX edit.
