# R328 Card A record base origin and bounds before indirect writes

Task ID: r328_a_record_base_origin
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q1: in the decoded static corpus, do the two loop families that contain the three bounded register-indirect writes at 0x7d4b2c, 0x7d4b46 and 0x7d5971 obtain their bounds from the same decoded origin, namely the two globals 0x87cb98 and 0x87cb9c whose PE dwords are 3 and 7, before the writes execute in decoded linear order? The distinguishing observation is a complete backward slice inside the strict ret-bounded owner body from each write address to the defining rows of its base and bound registers, with all intermediate arithmetic rows and branch contexts, plus a forward consistency check that the same definitions reach the write rows.

Hypotheses:
H1: both loop families have the same decoded origin. The first family loads 0x87cb98 and 0x87cb9c at 0x7d4b0f and 0x7d4b15, adds them at 0x7d4b1a, reloads them at 0x7d4b31 and 0x7d4b37, adds them at 0x7d4b3e, and reaches the two writes at 0x7d4b2c and 0x7d4b46 through index ecx and base edi. The second family loads the same globals at 0x7d5952 and 0x7d5958, adds them at 0x7d595e, reloads them at 0x7d5976 and 0x7d597c, adds them at 0x7d5983, and reaches the write at 0x7d5971 through index edx and base edi. The per-field offset sequence lea reg reg reg2, shl reg 2, add reg 0xc, memory operand reg plus 0x50 base minus 4 appears before each write.
H2: at least one loop family has a different decoded origin for its base or bound, or a conditional, call-clobbered, or ret-crossing path prevents the stated global-load definitions from reaching the write rows.
H3: the decoded rows are insufficient because indirect control flow or unresolved fallthrough makes the origin decision ambiguous.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: R324 owner windows include 0x7d4a10..0x7d4b91 and 0x7d58f0..0x7d5a2d. R325 established that the three indirect writes target the pointed-to 12-byte record array, not the count global 0x87cba4. This card tests only the common decoded origin and bounds of the base loads, not runtime values.

Method and once-only evidence command: write one self-contained Python script at /home/t628/projects/ra2-campaign-forge/_r328/a/evidence.py that streams the TSV once, reads only bounded PE header and anchor windows, and emits all output once to /home/t628/projects/ra2-campaign-forge/_r328/a/result.txt. Do not use Capstone detail mode on any whole section. Do not launch gamemd.exe. Collect:
1. corpus hash, row count, parse failures, PE hash, section table, and expected-hash match flags.
2. the strict ret-bounded owner windows containing 0x7d4b0f, 0x7d4b15, 0x7d4b2c, 0x7d4b31, 0x7d4b37, 0x7d4b46, 0x7d5952, 0x7d5958, 0x7d5971, 0x7d5976 and 0x7d597c, including start, end, row count and every ret row.
3. exact decoded rows for all addresses in item 2, plus 0x7d4b1a, 0x7d4b1c, 0x7d4b1e, 0x7d4b20, 0x7d4b23, 0x7d4b26, 0x7d4b29, 0x7d4b3d, 0x7d4b3e, 0x7d4b40, 0x7d4b42, 0x7d4b44, 0x7d4b48, 0x7d595e, 0x7d5960, 0x7d5961, 0x7d5963, 0x7d5965, 0x7d5968, 0x7d596b, 0x7d596e, 0x7d5982, 0x7d5983, 0x7d5985, 0x7d5987 and 0x7d598c, with address, bytes, mnemonic and operands.
4. a backward slice for each of the three writes over registers edx, eax, edi, ecx, ebx and esi, listing every reaching definition from the write back to the global loads, with row index, conditional flag, call-after-definition flag, and whether the definition stays inside the same owner window. State the final reaching-definition set for each register at each write.
5. a forward decoded-linear check from each global-load pair to the relevant write, listing all row indices where the loaded register or a register derived from it is written again before the write, and state whether any redefinition intervenes on the straight decoded sequence.
6. exact PE anchor bytes and file offsets for the two global-load rows at 0x7d4b0f, 0x7d4b15, 0x7d5952 and 0x7d5958, and dwords 3 and 7 at VA 0x87cb98 and 0x87cb9c, with the section mapping used.
7. controls: hash match, row count 1392706, parse failures zero, positive rows present with expected bytes 8b0d98cb8700 at 0x7d4b0f, a19ccb8700 at 0x7d4b15, 8b1598cb8700 at 0x7d5952 and 8b0d9ccb8700 at 0x7d5958; fake addresses 0x7d4b30, 0x7d4b47 and 0x7d5972 must be absent; negative tokens 0x87cb99, 0x87cb9d and 0x87cba5 must have zero exact operand-token hits; output files must have zero CR and zero backticks.

Verdict discipline: choose H1, H2 or H3 only from emitted output. This is a decoded static-origin statement, not a runtime execution-order claim, not an object-identity claim, and not a gate or FACT_INDEX edit. Deliverables: /home/t628/projects/ra2-campaign-forge/_r328/a/evidence.py, result.txt, SUMMARY_A.md. All files LF only and zero backticks. Finish with one verification command that prints existence, sha256, line counts, CR count and backtick count for all three files, then report task id, framework turns used and elapsed minutes.
