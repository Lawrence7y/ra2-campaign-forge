R306 AUDIT CARD: read-only cross-family audit of R306 static evidence

You are an auditor. Do not modify cards, invariants, gates, prior round directories or executor outputs. Use read-only commands only. Requested budget: 50 turns. Produce one self-contained audit script and one output file.

Context: two executor cards are running against _r281_lead/insn.tsv and ra2bench/gamemd.exe. Card A tests whether global 0x87c584 has only the writer at 0x7cf778 and only the reader at 0x7cf762. Card B tests whether globals 0xb78b8c and 0xb78b90 form a start/end cursor pair in the same function near 0x7cfb13, with 0xb78b90 written at 0x7cfb03 and compared at 0x7cfdf5. The executor outputs will be in _r306/cardA/result.txt and _r306/cardB/result.txt.

Use ONE self-contained Python 3 script and ONE command to output all audit evidence. The script must:
1. Verify sha256 of TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, and TSV row count 1392706.
2. Stream the TSV once and independently count exact operand-token occurrences of 0x87c584, 0xb78b8c and 0xb78b90, with decimal equivalents 8897924, 12028812 and 12028816, and direct E8 calls to 0x7cf762 and 0x7cf768. Print hits with address, raw bytes, mnemonic and operands.
3. Use pefile small reads to verify positive-control bytes: 0x7cf762 starts a184c58700, 0x7cf768 starts 8b442404, 0x7cf778 contains a384c58700, 0x7cfb03 starts a3908bb700, 0x7cfb63 starts a18c8bb700, 0x7cfdf5 starts 3b1d908bb700, and negative-control fake addresses 0x87c585, 0xb78b8d and 0xb78b91 have no exact operand-token hits in the TSV.
4. Read executor result.txt files when present; for each verdict line, restate it and compare it with the independent census. Classify each comparison as PASS, FAIL or INF when the executor output is missing. Do not trust executor counts without recomputation.
5. Write the audit output to _r306/audit/audit_out.txt and print sha256 of that file at the end after writing it.

Deliverables under _r306/audit/: audit_r306.py, audit_out.txt. All files LF, no CR bytes, no backticks anywhere in card-facing files. Return a compact final verdict list; do not paste the whole output into your chat response.
