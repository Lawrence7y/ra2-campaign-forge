# R301I Audit Card - independent byte and TSV recomputation

You are a static reverse-engineering auditor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte seeks and the decoded TSV only.

Your job is to independently recompute the factual claims that the two executor cards are asked to make, without trusting their summaries. C1 through C5 must each be marked PASS or FAIL with exact numbers and raw bytes.

C1: PE raw windows at 0x7d1059, 0x7d33d5, 0x7c9442 and 0x7c946e are inside a valid section by VA to file-offset translation and match the decoded TSV bytes at those addresses. Print each 48-byte hex window and the section name.
C2: the exact operand census over the whole TSV for 0xb782c4 and 0xb782c8 has counts and addresses that you recompute from scratch, and the fake tokens 0xb782c5 and 0xb782c9 have zero exact hits.
C3: the raw-rel32 E8 in-edge counts for 0x7c9430, 0x7c9442, 0x7c946e, 0x7d1059 and 0x7d33d5 are recomputed from scratch, and fake entries 0x7c9431, 0x7c9443, 0x7c946f, 0x7d105a and 0x7d33d6 have zero exact E8 in-edges.
C4: the strict first-ret body at 0x7c9442 contains a read of [esp+4], a comparison against -0x20, an E8 to 0x7c946e, and no operand hits on 0xb782c4 or 0xb782c8; print the strict row count, summed bytes and the exact decoded rows.
C5: bounded PE reads show the 0x7d1059 and 0x7d33d5 byte windows decode to two separate comparison instructions on the global field, and neither is an immediate or register-only comparison; print the decoded instructions and their raw bytes.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r301i/audit/audit.py that performs one streaming TSV pass plus bounded PE reads, emitting all results in one file _r301i/audit/audit_out.txt. Include positive controls: the known push at 0x7c9430, the known call at 0x7c97a1, and the known sha256 values of the PE and TSV. Include negative controls: fake tokens zero, no CR byte and no backtick in output.

Output _r301i/audit/audit_out.txt with C1 through C5 PASS or FAIL, exact addresses, raw bytes, counts, hashes, controls, and requested versus actual turn count if available. All files LF only, zero CR and zero backticks.
