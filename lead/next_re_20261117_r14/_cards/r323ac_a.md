# R323AC Card A - RTTI naming of the 12-byte record facility

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded TSV streaming and bounded PE reads only.

Question: can the 10-item 12-byte record facility at globals 0x87cba0/0x87cba4 be named from RTTI or type descriptors reachable from the three exact consumer ret bodies 0x7d482c, 0x7d4975, 0x7d58f0? The distinguishing observation is whether any of those strict bodies contain a decoded vptr write or a reference to an RTTI Complete Object Locator / type descriptor whose demangled name is present in symbols.json or in the PE string table, and whether that name is consistent with the record stride and count.

Hypotheses:
H1: at least one strict consumer body contains a decoded vptr write to an RTTI-backed type descriptor naming the facility, with byte and string evidence.
H2: no such RTTI-backed naming exists in any strict body; the facility remains unnamed and only the numeric stride/count is established.
H3: RTTI candidates exist but cannot be tied to a strict body by direct decoded operand, so naming is inconclusive.

Corpus (stream once, do not load all into memory):
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Prior evidence: globals 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 raw dwords 0x78/0x3/0x120/0xa, helper 0x7d4b92 compares key at +4, helper 0x7d5a2e compares key at +0, both use 12-byte stride and count at 0x87cba4. The shared-table consumer is 0x7d4a10 with copy-on-write guard at 0x7d4888..0x7d48b0.

Method and once-only evidence command: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r323/ac/cardA/evidence.py that streams the TSV once, collecting only rows for the three strict bodies, and emits ALL output once to /home/t628/projects/ra2-campaign-forge/_r323/ac/cardA/result.txt. Do not make separate probe commands. Collect:
1. For each strict body, print the start and first ret boundary row, total decoded row count, every row containing a dword literal or memory operand in 0x400000..0x900000 that could be a vptr write (mov/movzx on a [base] destination with immediate source), and every row whose operands reference any of the four globals by exact address.
2. Scan symbols.json once for names containing Vector, Array, List, Record, Table, Class or the exact addresses; print every matched name with its address and a boolean stating whether that address falls in one of the strict bodies.
3. From the PE, read the 64-byte raw anchors at 0x87cb90..0x87cbaf and at each distinct vptr-write immediate found in step 1; print file offsets and little-endian dwords. Search the PE bytes once for type-descriptor-like strings containing DynamicVectorClass, Vector, Record, List, Table or RandomMap within 0x400 bytes of any referenced descriptor address; print exact string offsets and bytes.
4. Positive controls: exact decoded rows for the global 0x87cba0 reference and the known vptr write 0x595cf4 must be found by the same filter. Negative controls: fake addresses 0x87cba1, 0x87cba3, 0x7d482d, 0x7d4976, 0x7d58f1 must yield zero exact decoded rows.
5. Controls: corpus sha256, row count 1392706, PE sha256, symbols sha256, zero CR and zero backtick bytes in all output files. Report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. No runtime claim, no dynamic inference. Final files: _r323/ac/cardA/evidence.py, _r323/ac/cardA/result.txt, _r323/ac/cardA/SUMMARY_A.md with verdict, exact counts, PE anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
