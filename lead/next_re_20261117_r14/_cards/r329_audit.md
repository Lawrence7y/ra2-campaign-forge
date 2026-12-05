# R329 independent audit of static capacity and field evidence

Task ID: r329_audit
Role: auditor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Audit A-side task 2060 card r329_q1_capacity_cmp and B-side task 2061 card r329_q2_field50_writes. Read card text, executor result.txt and SUMMARY files, then independently recompute from the corpus and PE anchors with one bounded script. Do not trust executor prose. Do not launch gamemd.exe. Do not edit gate or FACT_INDEX.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
A deliverables: _r329/a/evidence.py, result.txt, SUMMARY_A.md. B deliverables: _r329/b/evidence.py, result.txt, SUMMARY_B.md.

Check independently:
1. exact hashes, row counts, parse failures, six positive exact instruction rows and six fake-address absences.
2. strict ret owner windows around 0x7d48de, 0x7d4b96, 0x7d5a32, 0x7d4b2c, 0x7d4b46 and 0x7d5971.
3. all 0x50 displacement rows in windows 0x7d4a10..0x7d4b91 and 0x7d58f0..0x7d5a2d, and the absence of count-versus-0x50 compare in the count-reader windows.
4. exact role of 0x7d48e4, 0x7d48ed and 0x7d48f0, and exact rows 0x7d4b26 and 0x7d596b for field 0x50 sources.
5. output hygiene: all six deliverables LF only, zero CR, zero backticks.

Write one script at /home/t628/projects/ra2-campaign-forge/_r329/audit/evidence.py emitting /home/t628/projects/ra2-campaign-forge/_r329/audit/result.txt and a concise /home/t628/projects/ra2-campaign-forge/_r329/audit/AUDIT.md with a tally of AGREE, DISAGREE and UNSUPPORTED for each of six named claims A1 through A3 and B1 through B3. A1: A verdict H2. A2: no count-to-0x50 capacity compare in three reader windows. A3: A deliverables exist and are hygienic. B1: B verdict H1. B2: field 0x50 source rows are 0x7d4b26 and 0x7d596b. B3: B deliverables exist and are hygienic. The lead will independently recompute every audit conclusion. Finish with one verification command printing existence, sha256, line counts, CR count and backtick count for the three audit files, then report task id, framework turns used and elapsed minutes.
