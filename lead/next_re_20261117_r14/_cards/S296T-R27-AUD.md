# S296T Audit - cross-family read-only verification

You are a cross-family read-only auditor on t628. Requested budget: 50 turns. Do NOT modify any file. Do NOT launch gamemd.exe. Do NOT use whole-.text detail disassembly. Check claims by reading produced evidence files and small bounded PE or TSV reads only.

Read these files when present:
_r296t/cardA/result.txt
_r296t/cardA/SUMMARY_A.md
_r296t/cardB/result.txt
_r296t/cardB/SUMMARY_B.md

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ImageBase 0x400000.

Answer these seven checks with PASS or FAIL and one line of concrete evidence each:
P1: do both write rows 0x5ff593 and 0x5ff715 contain bytes c744244498217e00 and operands dword ptr [esp + 0x44], 0x7e2198, and is the interval row count 292 from 0x5ff413 through 0x5ff7f6 inclusive?
P2: are the conditional-jump count 15, unconditional-jmp count 2, and target class counts all-branches before-first-write 8, between-writes 5, at-or-after-second-write 4, outside-function 0 consistent with the emitted branch list?
P3: does Card A H2 claim a static path from the predecessor of the first write to the second write, and is that claim supported by the emitted CFG fields static_path_reaches_both_writes=True and predecessor_write1_0x005ff590_reaches_write2=True?
P4: are the two PE anchors aligned bytes at 0x5ff593 and 0x5ff715 exactly c744244498217e003d81000000894424 and c744244498217e00897424140f8f91fe, with address+1 bytes different?
P5: does Card B report exactly ten operand hits for 0x7e2198, all store-immediate, with zero load, register-transfer, call-or-jmp and other?
P6: are the first eight dwords of PE vtable 0x7e2198 slot0 0x4115d0 and slots 1 through 7 0x4c9150, and is slot0 inside the ret-delimited body 0x4115c2 to 0x4115ed containing the 0x4115d9 write?
P7: do both cards avoid runtime landing point, object identity and allocation inference, and do their reported hashes match the corpus and PE expected values?

Write the final answer to _r296t/audit/audit_out.txt as LF-only text with zero CR and zero backticks, one P1..P7 line each starting PASS or FAIL, then a short verdict on whether the two cards conclusions are sound. Also report your actual turn count in that file. Return the same content in your final message.
