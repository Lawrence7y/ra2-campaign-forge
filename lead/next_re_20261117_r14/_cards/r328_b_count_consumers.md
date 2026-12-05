# R328 Card B count reader first decoded use

Task ID: r328_b_count_consumers
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q2: after each of the three decoded reads of the count global 0x87cba4 at 0x7d48de, 0x7d4b96 and 0x7d5a32, what is the first decoded use that consumes the loaded count value in ecx inside the same strict ret-bounded caller body? The distinguishing observation is a forward dataflow slice from the defining mov row to the first arithmetic, compare, address-computation, store, push or call use of ecx, with all intervening rows, ret boundaries and register redefinitions listed. Decide between H1 (a common first-use semantics exists across all three readers), H2 (the first uses differ in a way that changes the interpretation of the count), and H3 (decoded rows are insufficient because control flow or redefinition prevents a unique first use).

Hypotheses:
H1: all three readers first consume ecx in a 12-byte stride computation before any memory or call use: 0x7d48de is followed by 0x7d48ea lea ecx,[ecx+ecx*2] and 0x7d48ed lea ecx,[edx+ecx*4]; 0x7d4b96 is followed by 0x7d4ba9 lea edi,[ecx+ecx*2]; 0x7d5a32 is followed by 0x7d5a44 lea edi,[ecx+ecx*2]. Each first use establishes a 12-byte stride from the count value.
H2: at least one first use is not a 12-byte stride computation, or a redefinition, ret, conditional branch or call changes the interpretation before the stride computation.
H3: the first use cannot be resolved uniquely from decoded rows.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: the count reads are rows 0x7d48de, 0x7d4b96 and 0x7d5a32, each with bytes 8b0da4cb8700 and operands ecx, dword ptr [0x87cba4]. R325 established zero decoded writes to the count global. This card tests the first decoded consumption of the loaded value, not a runtime value.

Method and once-only evidence command: write one self-contained Python script at /home/t628/projects/ra2-campaign-forge/_r328/b/evidence.py that streams the TSV once, reads only bounded PE header and anchor windows, and emits all output once to /home/t628/projects/ra2-campaign-forge/_r328/b/result.txt. Do not use Capstone detail mode on any whole section. Do not launch gamemd.exe. Collect:
1. corpus hash, row count, parse failures, PE hash, section table, and expected-hash match flags.
2. exact decoded rows for the three reader addresses and for every instruction from each reader to its candidate first use inclusive, with address, bytes, mnemonic, operands and row index.
3. the strict ret-bounded owner window for each reader: nearest preceding decoded ret, nearest following decoded ret, row count, and all ret rows inside the interval. State whether the candidate first use lies in the same owner window and before any ret.
4. a forward dataflow slice for ecx from each reader to the first instruction that reads ecx as a source operand, listing every intervening row, whether it writes ecx, whether it reads ecx, whether it is a call, jcc, jmp or ret, and the resulting first-use classification among arithmetic, compare, address, store, push, call, other or unresolved.
5. for each first use, list every subsequent decoded row within the next eight rows that consumes the original or derived value through ecx, edi or another register, with address, bytes, mnemonic and operands, so the 12-byte stride chain can be checked locally.
6. a whole-corpus check that the rows 0x7d48de, 0x7d4b96 and 0x7d5a32 are unique and each has exact bytes 8b0da4cb8700; check that fake addresses 0x7d48df, 0x7d4b97 and 0x7d5a33 are absent; check that negative tokens 0x87cb99, 0x87cb9d and 0x87cba5 have zero exact operand-token hits.
7. PE anchors with 32 raw bytes and file offsets for the three reader rows, and the VA-to-file mapping for 0x87cba4 with its dword 10.
8. controls: hash match, row count 1392706, parse failures zero, positive rows and fake-row guards, output files zero CR and zero backticks.

Verdict discipline: choose H1, H2 or H3 only from emitted output. This is a decoded static dataflow statement, not a runtime execution-order claim, not a gate or FACT_INDEX edit. Deliverables: /home/t628/projects/ra2-campaign-forge/_r328/b/evidence.py, result.txt, SUMMARY_B.md. All files LF only and zero backticks. Finish with one verification command that prints existence, sha256, line counts, CR count and backtick count for all three files, then report task id, framework turns used and elapsed minutes.
