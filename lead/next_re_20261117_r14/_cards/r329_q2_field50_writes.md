# r329 q2 field50 writes

Task ID: r329_q2_field50_writes
Role: executor
Provider: magpie-anthropic
Model: work/cn:hy4flash-free
Requested framework turns: 80

Question Q2: What decoded writes target field 0x50 of the pointed-to object in the two bounded record-array writer families, and what is their decoded provenance relative to the object passed through ecx?

The distinguishing observation is a whole-corpus list of decoded store instructions with memory displacement 0x50, restricted to the two owner families, followed by backward slices from each store value to its origin and forward checks that the stored value is not redefined before the store..

Hypotheses:
H1: All field 0x50 writes in the two families load their value from [ecx+0x50] of the same object or from a decoded register copy of that load, with exact rows inside the strict owner windows.
H2: At least one field 0x50 write obtains a value from a different object, global, immediate or unresolved source, or crosses a ret/call boundary before the store.
H3: Decoded rows cannot uniquely resolve the provenance because of aliasing, indirect control flow or unresolved external definitions.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 (headerless; 1392706 data lines verified by lead streaming hash), columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: R328 established count global 0x87cba4 PE dword 10 and reads at 0x7d48de, 0x7d4b96, 0x7d5a32; first decodes uses are 12-byte stride lea pairs at 0x7d48ea/0x7d48ed, 0x7d4ba9/0x7d4bac and 0x7d5a44/0x7d5a47. Record base globals 0x87cb98 and 0x87cb9c hold dwords 3 and 7 and feed 12-byte record-array writes at 0x7d4b2c, 0x7d4b46 and 0x7d5971. R323 established object-model vt==[esi] lines and [esi+0x50] candidate field. Do not launch gamemd.exe, do not use Capstone detail mode on whole sections, do not edit gate or FACT_INDEX.

Method and once-only evidence command: write one self-contained Python script at /home/t628/projects/ra2-campaign-forge/_r329/b/evidence.py that streams the TSV once (or bounded windows), reads only bounded PE header and anchor windows, and emits all output once to /home/t628/projects/ra2-campaign-forge/_r329/b/result.txt. Use disasm_lite or the existing decoded TSV only; no whole-section detail disassembly. Collect all requested items in one script run. All files LF only and zero backticks. Finish with one verification command that prints existence, sha256, line counts, CR count and backtick count for all deliverables, then report task id, framework turns used and elapsed minutes.
Required evidence groups:
1. corpus hash, row count, parse failures, PE hash, section table, hash match flags.
2. whole-corpus decoded store rows with memory operand ending in + 0x50 or [reg+0x50] form, with address, bytes, mnemonic, operands and row index; mark which rows fall in owner windows 0x7d4a10..0x7d4b91 and 0x7d58f0..0x7d5a2d.
3. every decoded load from [ecx+0x50] or equivalent object field 0x50 and every arithmetic or move row that propagates its value inside the two owner windows.
4. backward slice for each field 0x50 store in the two families to its defining rows, including global loads, object loads, arithmetic, branch and call contexts; state final reaching-definition set.
5. forward consistency check from each source load to the store, listing all redefinitions of the propagated register(s) before the store and whether any redefinition intervenes on the straight decoded sequence.
6. relative decoded order against record-array writes 0x7d4b2c, 0x7d4b46 and 0x7d5971, and count reads 0x7d4b96 and 0x7d5a32.
7. PE anchors with 32 raw bytes and file offsets for every cited row, plus section mapping used.
8. controls: hash match, row count 1392706, parse failures zero, positive exact rows 0x7d4b2c bytes 836402fc00, 0x7d4b46 bytes 890f, 0x7d5971 bytes 836439fc00; fake addresses 0x7d4b2d, 0x7d4b47, 0x7d5972 absent; negative tokens 0x87cb99, 0x87cb9d, 0x87cba5 zero exact operand-token hits; output zero CR and zero backticks. Verdict H1/H2/H3 only from emitted output. Deliverables: /home/t628/projects/ra2-campaign-forge/_r329/b/evidence.py, result.txt, SUMMARY_B.md.
