R334 independent audit plus string-pointer resolution

Static-only audit task on t628. Requested harness turns: 80. Report actual harness turns and any OVERTIME honestly. Do not launch gamemd.exe, do not use whole-text md.detail disassembly, do not infer runtime values, and do not edit gate or FACT_INDEX files.

Audit the two executor outputs when present:
/home/t628/projects/ra2-campaign-forge/_r334/a/result.txt
/home/t628/projects/ra2-campaign-forge/_r334/b/result.txt

Independently recompute each executor claim with one Python pass over /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv and one pefile read of /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not trust the executor numbers. Use streaming iteration, never whole-text detail disassembly.

Check at least the following, each with an AGREE or DISAGREE line and the recomputed value:
A1 corpus sha256, PE sha256, physical row count, parse failures.
A2 exact PE table bytes at 0x87cba8 through 0x87cc38, stride 8 index 12 value 0x1c, and the second-column pointer at that entry 0x7f99cc.
A3 all decoded operand references to 0x87cba8 and 0x87cc38, and the honest negative control for fake address 0x87cb00 that actually has two real references at 0x7d515e and 0x7d5258; verify those rows.
A4 strict ret-bounded body of 0x7d5f31, exact row count and table compare rows.
A5 all decoded direct call sites into 0x7d1386 and whether EAX from 0x7cd93c reaches ECX or arguments at 0x7cd87a.
B1 strict ret-bounded bodies for writers 0x7cf6ca and 0x7cf778, exact first/last addresses and row counts.
B2 decoded call rows inside those bodies and decoded call sites into each body.
B3 EAX backward writes inside each strict body and global references with read or write classification.
B4 PE anchors for 0x87c584, 0xb78b9c, 0x7cf778, 0x7cf6ca and the two body entries.
B5 verdict support for Q1 H2 and Q2 H3 from the recomputed evidence; if you find a stronger classification for B2 call target 0x7cf77f, state exact decoded rows and the reason.
H1 output hygiene: zero CR, zero backticks in all R334 output files, and honest turn accounting.

Write the audit to /home/t628/projects/ra2-campaign-forge/_r334/audit/AUDIT.md, plain ASCII, no backticks, no carriage returns. Write the audit script under /home/t628/projects/ra2-campaign-forge/_r334/audit/ and keep it for recomputation. Do not write outside _r334/audit. Report the file path and a concise summary when done.
