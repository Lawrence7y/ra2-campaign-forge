# R325 Audit card for caller provenance and record layout

Task ID: r325_audit
Role: auditor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

You are auditing two executor results. Do not trust their verdicts. Re-derive every claim from the raw corpus and PE with your own script in one command.

Raw corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Executor A result: /home/t628/projects/ra2-campaign-forge/_r325/a/SUMMARY_A.md and /home/t628/projects/ra2-campaign-forge/_r325/a/result.txt. Verdict H2: caller bodies contain record-base bounded register-indirect writes at 0x7d4b2c and dword [edx+eax-4], 0, 0x7d4b46 and dword [edi], ecx, 0x7d5971 and dword [ecx+edi-4], 0. Callers found: 0x7d48bd to 0x7d4b92, 0x7d4a7b to 0x7d4b92, 0x7d5903 to 0x7d5a2e. Zero exact writes to 0x87cba4.

Executor B result: /home/t628/projects/ra2-campaign-forge/_r325/b/SUMMARY_B.md and /home/t628/projects/ra2-campaign-forge/_r325/b/result.txt. Verdict H1: globals 0x87cb98, 0x87cb9c, 0x87cba0, 0x87cba4 are one contiguous 16-byte record with PE dwords 3, 7, 120, 10 and lea stride evidence.

Audit point A1: independent full-corpus search for every direct call whose immediate target equals any of the three strict reader owner starts 0x7d482c, 0x7d4b92, 0x7d5a2e. Report all call rows with bytes and operands. Determine if executor A caller set is complete or missing cases.

Audit point A2: CRITICAL. Determine what the three register-indirect writes actually target. Trace the provenance of edx, eax, edi, ecx at 0x7d4b2c, 0x7d4b46 and 0x7d5971 from their defining rows. Are these writes to the global count slot 0x87cba4, or are they writes to an object pointed to by the values loaded from globals 0x87cb98 and 0x87cb9c? The original lead question asks whether any caller body writes theCOUNT global 0x87cba4 through a non-exact or register-indirect operand. Give a single clear verdict H1-no or H2-yes for that exact question, and say whether executor A verdict answers the same question or a different one.

Audit point A3: verify the positive control reader rows and owner windows by streaming the corpus once. Verify executor A reported instruction rows are present with matching bytes. Check for backticks and CR in executor outputs.

Audit point B1: independently parse the PE section table and map 0x87cb90 through 0x87cba7 to file offsets. Verify the 64-byte anchor hex and the first six dwords. Confirm or refute the claimed file offset 0x47cb90 and values 3, 7, 120, 10.

Audit point B2: independently verify the exact-reference census of 13 rows across five owners, the negative control tokens and the minus-0x100 anchors. Check whether the lea stride interpretation is supported by concrete decoded bytes and whether it establishes the four globals as one record or only establishes a stride inside a pointed-to object. Give a single clear verdict H1 or H2 for the lead question about PE layout supporting a shared 12-byte record plus count.

Deliverable: /home/t628/projects/ra2-campaign-forge/_r325/audit/AUDIT.md. Use one self-contained deterministic script, bounded memory, LF-only output, zero backticks. The report must contain a per-point A1 A2 A3 B1 B2 verdict line with exactly AGREE or DISAGREE relative to each executor, plus exact evidence rows and bytes, plus a final tally line AGREE count, DISAGREE count, UNSUPPORTED count. Finish with one verification command checking file existence, sha256, line count, CR count and backtick count, then report task id, framework turns used and elapsed minutes.
