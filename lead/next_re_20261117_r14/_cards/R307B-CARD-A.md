# R307B Card A - 0xb78bc4 table consumers and object field semantics

Static reverse-engineering executor on t628. Requested budget 80 turns, deliver early once reproducible. No gamemd.exe launch. No whole-text detail disassembly. Stream the decoded TSV and use bounded PE byte reads only.

Question: after R301/R307A established that 0xb78bc4 holds a 20-entry dword table of pointers to stride-0x20 objects at 0x87bf50..0x87c1b0, what do the 17 consumer-side reads actually do with those pointers, and is there a common field-offset interpretation (especially +0x0c, +0x10, +0x1c) supported by repeated code patterns? Distinguishing observation: strict-body instruction sequences at each 0xb78bc4 read site showing load, index scale, field offsets, and comparison or call use; a single common field-offset profile would support a uniform object type, while divergent profiles refute it.

Hypotheses:
H1: the consumer sites share a dominant field-access profile (same offsets and comparable use such as vptr load, count load, or handle), supporting a uniform object type interpretation.
H2: the consumer sites diverge substantially in field offsets/use, so no uniform object-field semantics is supported; report the per-site profiles instead.

Corpus:
_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, columns addr,bytes,mnemonic,operands.
PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307b/cardA/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in the same directory. Do not split into multiple point probes. Required output:
1. hashes and row count; all 19 rows whose operand text contains b78bc4, classified as load/store by opcode.
2. For each of the 17 load sites, reconstruct the strict body from nearest preceding ret through first following ret capped at 200 instructions; print each instruction and compute a profile: whether the loaded pointer is indexed by a register scale (1,2,4,8), every distinct field offset referenced from that pointer within the body, and whether the pointer is passed to a call or compared to zero. Group sites by identical profile and report the histogram of profiles.
3. PE byte anchors: for each load site print 24 hex bytes at its file offset; confirm the a1/8b0d opcode bytes against the TSV bytes.
4. Check symbols.json for any vtable_va or vfunc address equal to 0x87bf50 or any 0x87bf50+0x20*k for k 0..19, print matches or zero.
5. Positive control: the 19 b78bc4 rows must match the known list including writers at 7cb365 and 7cb37e. Negative control: a fake global b78bc5 must yield zero operand rows in the same pass. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All output files LF only, zero CR, zero backticks. Deliver evidence.py, result.txt, SUMMARY_A.md with verdict, profiles, controls, hashes and actual turn count.
