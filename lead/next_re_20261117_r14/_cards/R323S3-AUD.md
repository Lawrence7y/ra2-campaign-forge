# R323-S3-AUD cross family audit of both static executor results

You are an independent static audit agent on t628. Requested budget 80 turns. Do not launch gamemd.exe. Do not use whole text detail disassembly. Do not trust executor verdicts; recompute from the corpus and PE yourself. All files LF only, zero CR, zero backticks.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr bytes mnemonic operands no header.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Executor A outputs to audit:
/home/t628/projects/ra2-campaign-forge/_r323/s3/a/result.txt
/home/t628/projects/ra2-campaign-forge/_r323/s3/a/SUMMARY_A.md
Executor B outputs to audit:
/home/t628/projects/ra2-campaign-forge/_r323/s3/b/result.txt
/home/t628/projects/ra2-campaign-forge/_r323/s3/b/SUMMARY_B.md

Write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/s3/audit/evidence.py that streams the TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r323/s3/audit/result.txt. Include corpus sha256 and row count, PE sha256, positive controls and fake address negative controls. Recompute with an independent method from the exact rows used by executors. One command per evidence run.

Recompute and report each item as AGREE or DISAGREE or UNSUPPORTED:
V1 corpus sha256 physical row count parse failures and PE sha256.
V2 exact decoded row and five neighbours at 0x7d13bf.
V3 strict ret bounded owner body of 0x7d13bf with preceding ret following ret first last row count and full rows if at most 120.
V4 exact decoded row at 0x7d13f8 and its strict three row helper body including field 0x50 store at 0x7d13fc.
V5 whole corpus direct call census into 0x7d13f8 and into 0x7d13bf, with exact caller addresses.
V6 strict body of 0x7d13bf: field 0x50 references, vptr-like immediate writes, argument setup rows for the call, and direct call targets, with explicit zero counts.
V7 exact decoded row and ten neighbours at 0x00410c70 and whether a strict ret bounded body exists.
V8 direct call census into 0x00410c70 and into 0x7d06e8, explicitly testing presence of 0x7c9461 in the latter.
V9 strict body containing 0x7c94b3 and 0x7c9461, and whether the slot value 0x00410c70 or 0x7d06e8 is loaded before either call.
V10 PE raw32 anchors at 0x7e1278, 0x00410c70, 0x7c94b3, 0x7c9461, 0x7d06e8, 0x7d13bf, 0x7d13fc and both strict body boundaries.
V11 executor A verdict H1 H2 or H3 and executor B verdict H1 H2 or H3, judged against your own exact rows.
V12 file hygiene of all four executor outputs: zero CR zero backticks, declared requested turns 80, actual turns if available, OVERTIME stated if present.

Final files: _r323/s3/audit/evidence.py result.txt AUDIT.md. AUDIT.md must give one verdict per item and state requested turns 80 and actual harness turns if available and any OVERTIME explicitly. No runtime claim and no object identity claim beyond decoded rows.
