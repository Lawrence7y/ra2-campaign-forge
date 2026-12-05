# R324 Audit - independent cross-check of cards A and B

Role: audit. Family: hy4. This report uses only static evidence from the existing card outputs, the raw decoded corpus and the PE file. No gamemd.exe execution and no dynamic inference was used.

## Audited files and sha256

- _r324/a/SUMMARY_A.md: c70acc40cefb8fdb9f588a4449d91e7089fda4038e6a48ff9067211978d2893a
- _r324/a/result.txt: ac538e28d2b48a45a51a11d31ba3f29792ca128cbcbca0070fdf7b8d07c18d9b
- _r324/a/evidence.py: 75e241127e9c3e0c028a9a47340eec3504c5241d1663a89a6d47ff4e6702b2b8
- _r324/b/SUMMARY_B.md: 6a1ec95f22cf3718790910b8359da6e7107791f16c43074cd31238c1d04bb5d1
- _r324/b/result.txt: fc460b43cb661aa6e7ec16524335bf024124b81a15e0325f7c1c3a44ac5af56a
- _r324/b/evidence.py: 65951e225548326825d2dadbb39c5d937bba1ecc7c5bb0b1b34d5f0b0b676f50
- _r281_lead/insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- ra2bench/gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

All six card output files have zero CR bytes and zero backtick bytes. The corpus SHA and PE SHA match the values required by the dispatch card. The corpus has 1392706 rows.

## Verification method

One bounded streaming pass recomputed the fragment size and boundaries, exact anchor rows, esi and ecx write counts, call and jmp classification, a leader based CFG replica with reachability and dominators, all four global reference counts with ret-bounded owner windows, all controls, and all file hashes. PE section translation and raw bytes were read directly from the PE file with bounded reads. No full disassembly object list was retained and no executable was launched.

## Claim verdicts

A1 AGREE - _r324/a/SUMMARY_A.md:13 and _r324/a/result.txt:5-12 report the exact 5069-row fragment from 0x0066d527 to 0x00671e8b and the exact rows 0x0066d547 mov esi, ecx, 0x0066fe06 mov ecx, dword ptr [esi + 0x13ec], 0x0066fe0c mov edx, dword ptr [esi + 0x13e8] and 0x0066fe26 fstp qword ptr [esi + 0x13e8]; independent counts are esi 3 and ecx 982, matching _r324/a/result.txt:15.
A2 AGREE - _r324/a/SUMMARY_A.md:16-20 and _r324/a/result.txt:1790-1793 report baseline 1014 blocks and 2044 edges, reachable-from-first-body-row 1, writer block 1, writer-removed 1 block and 2042 edges, and for tails 0x0066fe06 and 0x0066fe0c block 662 with two incoming edges and for 0x0066fe26 block 663 with two incoming edges; dominator set size 1014, writer in dominators true and zero bypass paths are all reproduced by an independent leader CFG replica and by the all-false bypass enumeration in _r324/a/result.txt:1794 onward.
A3 AGREE - _r324/a/SUMMARY_A.md:15 and _r324/a/result.txt:1002-1003 report 719 direct calls, 0 register-indirect rows, 65 direct jmps and 0 unresolved branches; an independent scan of the 5069 fragment rows finds 719 rows with mnemonic call, 65 with mnemonic jmp, no indirect call or jmp row, no non-numeric call or jmp operand, and no unresolved branch inside the corpus. The single je target 0x671e8e is outside the fragment but resolves to a decoded corpus address, so it is not an unresolved row; the may-clobber conclusion follows from the emitted writer, call, dominator and bypass evidence.
A4 AGREE - _r324/a/SUMMARY_A.md:22-24 and _r324/a/result.txt:4748-4752 report PE image base 0x00400000, machine 0x014c, five sections and 64-byte raw anchors at file offsets 0x0026d547, 0x0026fe06, 0x0026fe0c and 0x0026fe26; independent PE section translation and bounded raw reads reproduce every listed 64-byte hex string and the leading bytes 8bf1, 8b8eec130000 and dd9ee8130000 used in the positive controls at _r324/a/result.txt:5738-5740. The negative control addresses 0x0066d548, 0x0066fe07 and 0x0066fe27 have zero exact decoded rows, matching _r324/a/result.txt:5741-5743.
B1 AGREE - _r324/b/SUMMARY_B.md:21-27 and _r324/b/result.txt:12-17 report 0x87cb98 total 4 owners 2 reads 4 writes 0 address-only 0, 0x87cb9c total 4 owners 2 reads 4 writes 0 address-only 0, 0x87cba0 total 2 owners 1 reads 2 writes 0 address-only 0, and 0x87cba4 total 3 owners 3 reads 3 writes 0 address-only 0; all four rows and the total of 13 references and five distinct owners are reproduced by independent token matching over the raw corpus.
B2 AGREE - _r324/b/SUMMARY_B.md:29-59 and _r324/b/result.txt:18 onward attribute all 13 references to five nearest-ret owner windows and enumerate store and base-register evidence. An independent check confirms the decoded ret at 0x7d482b precedes the reported owner start 0x7d482c, the ret at 0x7d4a0d precedes 0x7d4a10, and the ret at 0x7d58ef precedes 0x7d58f0; the three reported owner ends 0x7d4974, 0x7d4b91 and 0x7d5a2d are decoded ret rows. All owner IDs, row counts, reference memberships and the store-none result are reproduced. The four base loads at 0x7d4b0f, 0x7d4b37, 0x7d5952 and 0x7d5958 with bounded base uses at 0x7d4b20, 0x7d4b46, 0x7d5965 and 0x7d5971 are present in the raw corpus and match the summary.
B3 AGREE - _r324/b/SUMMARY_B.md:61-83 and _r324/b/result.txt:160 onward report image base 0x400000, e_lfanew 0x50, section .data, VA 0x87cb90 mapped to file offset 0x47cb90 with the exact 64-byte hex string, first six dwords 8,0,3,7,120,10, and raw dwords 3,7,120,10 at 0x87cb98 through 0x87cba4; independent PE section translation and bounded reads reproduce all of them. The three positive control addresses are genuinely absent from the decoded corpus, the minus-0x100 rows 0x7d4892, 0x7d48a9 and 0x7d48de have byte-identical operands, and the five negative control addresses each have zero exact decoded rows, matching the classification in _r324/b/SUMMARY_B.md:76-83.
B4 AGREE - _r324/a/SUMMARY_A.md:1014-1023 and _r324/b/SUMMARY_B.md:76-79 report corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, row count 1392706 and PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; all three values are reproduced independently. Byte counts show zero CR and zero backticks in all six output files.
B5 AGREE - _r324/b/SUMMARY_B.md:5-17 and _r324/b/SUMMARY_B.md:47-59 stay within decoded-address-window evidence and explicitly disclaim runtime claims. _r324/a/SUMMARY_A.md:7-9 and _r324/a/SUMMARY_A.md:1027 also disclaim dynamic execution order and describe the result as a static decoded-CFG statement. The writer removal reports 2042 remaining edges and all conditional-definition bypass attempts report reachable_after_writer_removal=false; the tail dominator sets and writer membership are emitted at _r324/a/result.txt:1793 onward. The wording All decoded paths from fragment entry to the tail accesses cross the writer block is consistent with the emitted writer-dominates result and the single reachable block from the first body row, so no runtime or dynamic inference is smuggled into either verdict.

## Verdict counts

AGREE 10, DISAGREE 0, UNSUPPORTED 0.

Output path: _r324/audit/AUDIT.md
