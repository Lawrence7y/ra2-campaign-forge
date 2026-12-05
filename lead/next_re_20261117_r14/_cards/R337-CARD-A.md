# R337 Card A - writer of count global 0xb78b94 and semantics of the 0x14-stride record fields

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not do dynamic inference. Do not use whole-text detail disassembly. Use one bounded TSV streaming script and bounded PE byte reads only.

Question to answer: in R336 the consumer at 0x7cf6ed reads a 0x140-byte heap block at 0xb78b98, walks records from offset +0xc with a 0x14-byte stride (0x7cf70c lea esi,[eax+0xc]; 0x7cf735 add esi,0x14), and bounds its loop with cmp ebx,[0xb78b94] at 0x7cf739. Which instruction writes 0xb78b94, and what is the exact field use at record +0xc and +0x10 (which argument position to which call)? The distinguishing observation is a unique whole-corpus writer set for 0xb78b94 with its ret-bounded body, plus decoded call sites whose pushed arguments map directly from the +0xc and +0x10 fields.

Hypotheses:
H1: 0xb78b94 has exactly one writer in the whole decoded corpus, located in a ret-bounded body that also touches 0xb78b98 or 0xb78b9c; the +0xc and +0x10 fields are each loaded into a register and pushed as consecutive arguments to a single call identified by a PE import, so the field roles are fixed statically.
H2: 0xb78b94 has more than one writer, or its writer body is unbounded, or the +0xc/+0x10 fields are used only as memory operands without a resolvable call argument mapping; the field semantics stay at offset level only.
H3: the decoded corpus cannot resolve the writer or the field use uniquely, so the question stays unresolved.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000, .text VA 0x401000 raw offset 0x1000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r337/cardA/evidence.py that streams the TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r337/cardA/result.txt. In that single pass collect:
1. physical line count, parse failures, sha256 of TSV and PE with expected-hash match flags.
2. every row with a memory operand referencing 0xb78b94 (both read and write), with address, bytes, mnemonic, operands, and a write/read classification using mnemonic and operand order; report exact count.
3. for each writer row of 0xb78b94, the nearest preceding ret and nearest following ret by address, the count of rows in that interval, and a bounded 40-row decoded window around the writer.
4. every row in 0x7cf6ed..0x7cf762 whose operands reference a displacement from a base register that derives from eax+0xc (the esi chain from 0x7cf70c and 0x7cf735), with decoded rows; specifically map the pushes before 0x7cf751 (call ebp, HeapFree) and identify which pushed value derives from record +0xc and which from +0x10.
5. whole-corpus raw-byte count for each of these anchor byte strings: a3948bb700 (mov [0xb78b94],edx), a3988bb700 (mov [0xb78b98],eax), a39c8bb700 (mov [0xb78b9c],eax), 8d700c, 83c614, ff5518 or equivalent call sequence at 0x7cf751; report every raw offset and the decoded address when it maps.
6. PE 32-byte windows at 0x7cf739, 0x7cf70c, 0x7cf735, 0x7cf743, 0x7cf74b, 0x7cf751 and at each writer of 0xb78b94, with file offset and sha256 of each window. Negative control: raw bytes for a3948bb700 must appear exactly once if H1; fake address 0x7cf73a must have no exact decoded row.
7. controls: hashes match, row count 1392706, parse failures zero, each anchor row unique, fake address absent, writer body bounds consistent; report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. No runtime execution-order claim, no object type inference, no global state beyond the static writer and argument mapping. Final files: _r337/cardA/evidence.py, _r337/cardA/result.txt, _r337/cardA/SUMMARY_A.md with verdict, exact counts, writer body bounds, PE anchors, controls, hashes, and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
