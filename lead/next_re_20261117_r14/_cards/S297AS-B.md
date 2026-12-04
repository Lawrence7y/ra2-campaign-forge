# R297AS Card B - resolve 0x87f7e8 dereference reads and remaining 0x67e870 callers

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result is obtained. Do not launch gamemd.exe. Do not disassemble the whole .text with detail enabled. Use only the prepared corpus, symbols.json and bounded small-window PE byte reads.

Question: R297AR classified static .data address 0x87f7e8 as globally addressed zero-fill object storage with a MouseClass vptr write at 0x40d1b2, but found two dereference reads at 0x429331 and 0x6933a4, one followed at 0x42933e by an indirect call through edx. Does the static code show that these reads access the same object as the MouseClass vptr storage, or a separate pointer container whose value is a different object. A second question is whether the remaining callers of vptr writer 0x67e870 listed in the prior todo are allocator wrappers or construction roots.

Hypotheses:
H1: the two dereference reads at 0x429331 and 0x6933a4 load a pointer from the same storage written with the MouseClass vptr, and at least one listed caller of 0x67e870 writes a vtable literal or an offset 0x5518 field, so both are part of one construction family.
H2: the dereference reads fetch a pointer-container value distinct from the MouseClass vptr write, and the listed 0x67e870 callers contain no vtable literal stores, no offset 0x5518 writes and no allocator patterns, so the storage has mixed roles and the callers are generic helpers.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json

Method and once-only evidence command:
Write one Python script at /home/t628/projects/ra2-campaign-forge/_r297as/cardB/evidence.py that streams insn.tsv once, loads symbols.json once, reads PE bytes with small bounded seeks, and emits all output in one command to /home/t628/projects/ra2-campaign-forge/_r297as/cardB/result.txt. In that one script: (1) verify input hashes and TSV row count; (2) for each read site 0x429331 and 0x6933a4 emit a table of decoded TSV rows from 30 bytes before to 40 decoded rows after, with address, bytes, mnemonic and operands; (3) emit the exact bytes at 0x429331 and 0x6933a4 from PE with a 32 byte window each; (4) for each of the listed 0x67e870 caller starts 0x72ad20, 0x533fd0, 0x4a8960, 0x4c6320, 0x5349c0, 0x675210 and 0x67f9c0, emit decoded rows from the start until the first ret with a cap of 80 rows, and count immediate stores of vtable literals 0x7e195c, 0x7edfac and 0x7f108c, writes involving 0x5518, sub esp, and any direct call target; (5) compare the value written at 0x40d1b2 with the source register or address of the two dereference reads and state whether the read operand is the same dword cell; (6) emit positive and negative controls including fake address 0x87f7e9 with zero exact mov ecx token rows, and a sha256 over all emitted lines. Print all numbers from actual data only. Never estimate.

Controls:
Positive controls: PE sha256, TSV sha256 and TSV row count match expected; both read sites exist as exact addresses in the TSV; the write at 0x40d1b2 exists with value 0x7e1964. Negative control: fake address 0x87f7e9 has zero exact mov ecx token rows.

Verdict discipline:
Choose H1 or H2. State the exact distinguishing observation with address and byte sequence. If a caller start is not present in the TSV, say so explicitly and list the missing evidence. Do not infer runtime values or dynamic dispatch. No guessed numbers. All numbers must come from the emitted output.

Final files:
_r297as/cardB/evidence.py
_r297as/cardB/result.txt
_r297as/cardB/SUMMARY_B.md with verdict, read-site tables, caller body tables, comparison, controls, PE and TSV sha256, result sha256, and requested versus actual turn count if available.
All files must be LF only, zero CR bytes and zero backtick characters.
