R305 AUDIT CARD: independent cross-family verification of R305 A and B

You are a read-only auditor. Do not modify any gate, invariant, baseline file, card, or prior-round directory. Verify the following claims by independently re-deriving them from _r281_lead/insn.tsv and ra2bench/gamemd.exe with your own small script. Answer each tag PASS or FAIL with one line of evidence. Do not accept a claim merely because an executor asserted it.

A1: The TSV has 1392706 rows; sha256 of TSV is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; sha256 of PE is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
A2: PE byte at 0x7cf767 is c3; bytes at 0x7cf768 are 8b442404.
A3: Count of decoded direct E8 calls to exactly 0x7cf768 is zero; count to 0x7d0f45 is three; count to 0x7cfe1c is one at 0x7cfbdf. Fake target 0x7cf769 gets zero.
A4: There exists at least one immediate-load of constant 0x7cf768 into a register in the TSV, or there does not. State the exact count and the addresses.
A5: For each body containing an immediate-load of 0x7cf768, list indirect call/jmp registers in that body and decide whether an indirect dispatch to the setter is supported. State H1 or H2 and whether the executor's verdict matches.
A6: No store involving globals 0xb78b94/0xb78b98/0xb78b9c with immediate 0x7cf768 exists in the TSV. State the exact count.

B1: PE bytes at 0x7cfbdb are 3bd8, at 0x7cfbdd are 750e, at 0x7cfbdf are e838020000.
B2: In the decoded interval [0x7cf900,0x7cfc20], the last ebx write before 0x7cfbdb is at the address the executor claims; print its bytes and operands independently.
B3: The two cmp dword [ebx+8],0 instructions exist at 0x7cfbb4 and 0x7cfbd0; print their exact bytes and the following jcc targets.
B4: State whether ebx data-flow supports H1 (descriptor-table or known-global source) or H2 (caller-supplied pointer or earlier computed local); verify against the executor verdict.
B5: Check card hygiene: r305_a.md and r305_b.md contain no backtick characters and are LF-only; executor deliverables under _r305/cardA/ and _r305/cardB/ are LF-only and contain no backticks.

Use ONE self-contained Python 3 script and ONE command to output all tag results. Do not enable capstone detail on the whole text section. Do not start gamemd.exe. Print sha256 of your audit output file at the end.

Deliverables under _r305/audit/: audit_r305.py, AUDIT_R305.md, audit_out.txt. All files LF, no CR bytes, no backticks.
