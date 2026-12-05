# R332-AUD cross family audit of both static executor results

You are an independent static audit agent on t628. Requested budget 80 turns. Do not launch gamemd.exe and do not use whole text detail disassembly. Do not trust executor verdicts; recompute from the corpus and PE yourself with an independent method. All files LF only, zero CR, zero backticks.

Corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr bytes mnemonic operands no header. PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Executor outputs to audit: /home/t628/projects/ra2-campaign-forge/_r332/a/result.txt and SUMMARY_A.md, /home/t628/projects/ra2-campaign-forge/_r332/b/result.txt and SUMMARY_B.md.

Write one Python script at /home/t628/projects/ra2-campaign-forge/_r332/audit/evidence.py that streams the TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r332/audit/result.txt. Include corpus sha256 and physical row count, parse failures, PE sha256, positive controls, and fake address negative controls. One command per evidence run.

Recompute and report each item as AGREE or DISAGREE or UNSUPPORTED: V1 corpus hash row count parse failures and PE hash. V2 exact decoded row at 0x7cd87a and its five neighbours. V3 strict ret bounded caller body containing 0x7cd87a with boundaries first last row count and full rows if at most 120. V4 whole corpus direct call census into 0x7cd87a and 0x7d1386. V5 strict body field-0x50 vptr-like stores argument setup and direct call targets with explicit zero counts. V6 exact decoded rows at 0x7d1063 and 0x7d33df with five neighbours. V7 strict ret bounded bodies containing both retry callback call sites with boundaries first last row count and full rows if at most 120. V8 whole corpus direct call census into 0x7d1063, 0x7d33df, 0x7c9442 and 0x7c946e. V9 argument setup rows and deciding zero counts in both retry callback bodies. V10 PE raw32 anchors at 0x7cd87a, 0x7d1386, 0x7d1063, 0x7d33df, 0x7d06e8, 0x7c9442, 0x7c946e and all relevant strict body boundaries. V11 executor A verdict and executor B verdict judged against your exact rows. V12 file hygiene of all four executor outputs zero CR zero backticks requested turns 80 actual turns if available and OVERTIME if present.

Final files: _r332/evidence.py result.txt AUDIT.md. AUDIT.md must give one verdict per item and state requested turns 80, actual harness turns if available, and any OVERTIME explicitly. No runtime claim and no object identity claim beyond decoded rows.

NOTE: subagent budget reached zero before dispatch; do not dispatch this audit card in this round. Main session must perform an equivalent independent recomputation and record it in _r332/AUDIT.md.
