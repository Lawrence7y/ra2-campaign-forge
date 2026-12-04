R300K AUDIT CARD: independent cross-family verification of R300K A and B

You are a read-only auditor. Do not modify any gate, invariant, baseline file, card, prior-round directory or executor output. Verify the following claims by independently re-deriving them from _r281_lead/insn.tsv and ra2bench/gamemd.exe with your own small script. Answer each tag PASS or FAIL with one line of evidence. Do not accept a claim merely because an executor asserted it.

B0: TSV sha256 is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows; PE sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 with ImageBase 0x400000. Record the actual turn count from environment variable ACTUAL_TURNS in the output header.

A1: Exact operand-token census has four 0xb782c8 hits at 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8; only 0x7d06d2 is a write; 0xb782c9 has zero hits; exact 0x87c2a8 has four hits and 0x87c2a9 zero hits.
A2: PE imports resolve 0x7e11f4 to KERNEL32 InitializeCriticalSection, 0x7e11e8 to EnterCriticalSection and 0x7e11ec to LeaveCriticalSection; PE bytes at 0x7cda32, 0x7cda4d and 0x7cda63 are ff15f4117e00, ff15e8117e00 and ff15ec117e00.
A3: Strict ret-bounded body at 0x7d06be ends at 0x7d06e1 and has the sequence push esi, push 9, call 0x7cd9f5, mov eax,[esp+0xc], save old 0xb782c8 in esi, push 9, write 0xb782c8, call 0x7cda56, two pops and ret. State PASS only if all anchors and order are present.
A4: Raw E8 in-edges count to 0x7d06be is zero, to 0x7cd9f5 is 55 and to 0x7cda56 is 71; fake targets 0x7d06bf, 0x7cd9f6 and 0x7cda57 have zero.

B1: Raw E8 in-edges are 3 to 0x7d06e8 at 0x7c9461, 0x7d1063 and 0x7d33df, 2 to 0x7c9442 at 0x7c8e1d and 0x7c943a, and 2832 to 0x7c8e17; fake targets 0x7d06e9, 0x7c9443 and 0x7c8e18 have zero.
B2: The two nearest register-push operands before the dispatcher call are different between 0x7c9461 and each of 0x7d1063 and 0x7d33df. Print the exact pairs.
B3: The strict thunk body 0x7c8e17..0x7c8e24 is six rows and 14 bytes with push 1, push [esp+8], call 0x7c9442, pop ecx, pop ecx, ret, and contains no post-call eax use or memory store.
B4: PE bytes at all nine positive anchors 0x7c8e17, 0x7c8e19, 0x7c8e1d, 0x7c8e22, 0x7c8e23, 0x7c8e24, 0x7c9461, 0x7d1063 and 0x7d33df match TSV rows, and the four +1 controls differ.

Use ONE self-contained Python 3 script and ONE command to output all audit evidence. Script must stream the TSV exactly once and use small bounded PE reads only. Do not start gamemd.exe and do not enable capstone detail on the whole text section.

Write _r300k/audit/audit_out.txt with LF only, CR count zero and zero inverted quote characters. Requested budget 50 turns. Finish in one pass; do not probe commands one by one.
