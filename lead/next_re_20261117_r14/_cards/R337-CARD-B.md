# R337 Card B - wider consumers of GetVersion globals 0xb781d0, 0xb781cc, 0xb781c8

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not do dynamic inference. Do not use whole-text detail disassembly. Use one bounded TSV streaming script, bounded PE byte reads and pefile imports only.

Question to answer: R336 showed that 0x7cd835 calls GetVersion and stores three derived globals (0xb781d0 = low byte, 0xb781cc = low byte shifted plus AH, 0xb781c8 = AX shr 16) inside strict body 0x7cd80f..0x7cd869, and that neither 0x7cf6b1 strict body nor 0x7d1386 first 29 rows read them. Are these globals read anywhere else in the decoded corpus, and if so do any readers sit in a ret-bounded body that also references the heap path 0xb78b98/0xb78b9c or the GetVersion strict body? The distinguishing observation is a whole-corpus reader set with decoded rows, ret-bounded body membership, and direct data-flow from the read to a call or field that separates a real consumer from a coincidental address.

Hypotheses:
H1: the three globals have zero readers in the whole decoded corpus outside their own writer body; their only role in static code is the stored value, so no wider consumer can be named.
H2: at least one reader exists in a ret-bounded body, and its decoded row shows the loaded value flowing into a call argument, a compared branch, or an address calculation; that body may or may not overlap the heap path.
H3: the corpus has ambiguous readers that cannot be bounded or the data flow stops at a register with no identifiable use, so the wider-consumer question stays unresolved.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000, .text VA 0x401000 raw offset 0x1000.
Imports via pefile, GetVersion IAT slot at 0x7e1288.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r337/cardB/evidence.py that streams the TSV once and emits all output once to /home/t628/projects/ra2-campaign-forge/_r337/cardB/result.txt. Collect:
1. physical line count, parse failures, sha256 of TSV and PE with expected-hash match flags, and PE import resolution for 0x7e1288.
2. exact decoded rows for the three writer instructions 0x7cd84d, 0x7cd858, 0x7cd861 with bytes, mnemonics, operands, plus 6 rows before and after each.
3. whole-corpus census of every row whose operand text references 0xb781d0, 0xb781cc or 0xb781c8, classified by read versus write using mnemonic and operand order; report exact counts per global and exclude the three writers from the reader list.
4. for every reader row, nearest preceding ret and nearest following ret by address, the bounded interval row count, a 30-row decoded window around the reader, and whether the interval contains any reference to 0xb78b98, 0xb78b9c, 0xb78b94 or the address 0x7cd835.
5. raw-byte census in the PE .text for the exact operand encodings 890dd081b700, 890dcc81b700, a3c881b700, 8b0dd081b700, 8b0dcc81b700, a1c881b700; report every file offset and mapped VA, with expected unique-writer anchor and all reader candidates.
6. PE 32-byte windows at 0x7cd84d, 0x7cd858, 0x7cd861 and at each reader candidate, with file offset and sha256. Negative control: the three writer byte strings must each appear exactly once if R336 is correct; fake addresses 0x7cd84e, 0x7cd859, 0x7cd862 must have no exact decoded row.
7. controls: hashes match, row count 1392706, parse failures zero, writer rows unique, fake addresses absent, reader body bounds consistent; report positive and negative controls explicitly.

Verdict discipline: choose H1, H2 or H3 only from emitted output. No runtime execution-order claim, no causal claim from values to HeapCreate flags unless a decoded data path exists. Final files: _r337/cardB/evidence.py, _r337/cardB/result.txt, _r337/cardB/SUMMARY_B.md with verdict, exact reader counts, body bounds, PE anchors, controls, hashes, and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
