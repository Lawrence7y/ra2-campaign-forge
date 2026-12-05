# r329 q1 capacity cmp

Task ID: r329_q1_capacity_cmp
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q1: Within the three strict ret-bounded owner bodies that read count global 0x87cba4 at 0x7d48de, 0x7d4b96 and 0x7d5a32, is the 12-byte stride count compared against object field 0x50 as a capacity bound before any store into the record array?

The distinguishing observation is all decoded compare/test rows whose operands include a value derived from the count read and a value loaded from an address ending in 0x50, together with complete bounded slices from the count read and field load into the compare, and the relative decoded position of the comparison against 0x7d4b2c/0x7d4b46/0x7d5971 writes..

Hypotheses:
H1: In each of the three owner windows a decoded cmp or test combines the count-derived register with a register loaded from [base+0x50], and the compare appears before the record-array bound write in that owner.
H2: No such compare exists in at least one owner, or the field 0x50 value is absent, redefined, or used only as an address offset rather than a capacity value.
H3: Decoded rows are insufficient because ret boundaries, indirect control flow or unresolved aliases prevent unique attribution of the compare operands.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 (headerless; 1392706 data lines verified by lead streaming hash), columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: R328 established count global 0x87cba4 PE dword 10 and reads at 0x7d48de, 0x7d4b96, 0x7d5a32; first decodes uses are 12-byte stride lea pairs at 0x7d48ea/0x7d48ed, 0x7d4ba9/0x7d4bac and 0x7d5a44/0x7d5a47. Record base globals 0x87cb98 and 0x87cb9c hold dwords 3 and 7 and feed 12-byte record-array writes at 0x7d4b2c, 0x7d4b46 and 0x7d5971. R323 established object-model vt==[esi] lines and [esi+0x50] candidate field. Do not launch gamemd.exe, do not use Capstone detail mode on whole sections, do not edit gate or FACT_INDEX.

Method and once-only evidence command: write one self-contained Python script at /home/t628/projects/ra2-campaign-forge/_r329/a/evidence.py that streams the TSV once (or bounded windows), reads only bounded PE header and anchor windows, and emits all output once to /home/t628/projects/ra2-campaign-forge/_r329/a/result.txt. Use disasm_lite or the existing decoded TSV only; no whole-section detail disassembly. Collect all requested items in one script run. All files LF only and zero backticks. Finish with one verification command that prints existence, sha256, line counts, CR count and backtick count for all deliverables, then report task id, framework turns used and elapsed minutes.
Required evidence groups:
1. corpus hash, row count, parse failures, PE hash, section table, hash match flags.
2. strict ret-bounded owner windows for the three count reads, with nearest preceding and following ret rows and all ret rows inside.
3. exact decoded rows from each count read to its first 12-byte stride lea pair, plus every cmp/test in the same owner window with bytes, mnemonic and operands.
4. every decoded instruction within the owner windows whose operands contain literal 0x50, or whose memory operands contain 0x50 as displacement; classify load, store, lea, add, cmp, test, other.
5. backward dataflow slices for each candidate compare from the count read and from the 0x50 field load, including all redefinitions, calls and branch rows in between.
6. decoded order check for each owner: count read, 0x50 field load, compare, stride lea pair, record-array write; state which are present or absent.
7. PE anchor bytes and file offsets for all rows cited from item 6, and dword 0x87cba4 mapped to file offset.
8. controls: hash match, row count 1392706, parse failures zero, positive exact rows 0x7d48de bytes 8b0da4cb8700, 0x7d4b96 bytes 8b0da4cb8700, 0x7d5a32 bytes 8b0da4cb8700; fake addresses 0x7d48df, 0x7d4b97, 0x7d5a33 absent; negative tokens 0x87cb99, 0x87cb9d, 0x87cba5 zero exact operand-token hits; output zero CR and zero backticks. Verdict H1/H2/H3 only from emitted output. Deliverables: /home/t628/projects/ra2-campaign-forge/_r329/a/evidence.py, result.txt, SUMMARY_A.md.
