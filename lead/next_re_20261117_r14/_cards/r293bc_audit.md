# R293BC Audit - deepseek - readonly cross-family verification

Readonly audit task on t628. Use at most 50 turns. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts, card text, or output. Write only one file: /home/t628/projects/ra2-campaign-forge/_r293/r293bc/audit.txt. Use ONE Python command that emits every required check, statistics, positive and negative controls, and conclusion together. Do not modify any evidence files or four-piece files. Workdir /home/t628/projects/ra2-campaign-forge.

Audit these five claims. Give PASS/FAIL per claim with measured numbers and exact addresses. If a claim is overstated, state the narrower defensible wording.

C1. RTTI identity for vftable 0x7e1964: exactly one Complete Object Locator has pVFTable == 0x7e1964, at COL VA 0x7fab38 with COL pointer stored at 0x7e1960, TypeDescriptor VA 0x816c90, name .?AVMouseClass@@. Nearby pVFTable 0x7e195c also names MouseClass. symbols.json class MouseClass has vtable_va 0x7e1964 and vfunc_count 55 but col_va 0x7fa9b8 differs from the independently found COL.

C2. Table shape: from 0x7e1964 through 0x7e1a3c there are 55 consecutive dwords whose values all fall in .text (0x401000..0x7e038d), slot 0x48 at 0x7e19ac equals 0x5bda80, slot 0x60 at 0x7e19c4 equals 0x565bc0, and the stop dword at 0x7e1a40 is 0x7faba0, outside .text.

C3. Constructor writes: literal imm32 0x7e1964 occurs exactly 4 times in raw .text and all four are valid C7 stores at 0x40d1b2 [0x87f7e8], 0x40d295 [ebx], 0x5bda4a [esi], 0x5be0ad [ebp]. Bytes at 0x5bda62 are 898668550000 = mov [esi+0x5568],eax; bytes at 0x5bda68 are c786185500005c197e00 = mov dword [esi+0x5518],0x7e195c. Object lower bound >=0x556c is an inference from the largest observed displacement and must not be stated as a compiler-verified size.

C4. _r281_lead/insn.tsv indirect calls via [reg+0x48/0x58/0x60/0x70] total 1342, split 0x48=929, 0x58=79, 0x60=234, 0x70=100. Static existence of these calls does not prove the runtime vptr equals 0x7e1964.

C5. Four-piece append state: lead/next_re_20261117_r14/R14_COMMON.md contains section 2.422 and CR=1081; lead/GOAL_THREE_TARGETS_20261018.md contains section 1475 and CR=337; lead/LEAD_LOCK contains string R293AZ/BA/BB and CR=137; lead/next_re_20261117_r14/STATUS_BOARD.md CR=0 and line count <=300; lead/next_re_20261117_r14/BOARD_ARCHIVE.md CR=2952. The write script asserted on ARCHIVE sha because no archiving was needed at 253 lines; verify the final files are nevertheless consistent with these invariants.

Baseline hashes: gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

End audit.txt with TOTAL PASS/FAIL and a one-line VERDICT.
