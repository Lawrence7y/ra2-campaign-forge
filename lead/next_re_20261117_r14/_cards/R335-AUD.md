R335 independent audit of heap API naming and callers

Static-only audit task on t628. Requested harness turns: 80. Report actual harness turns and any OVERTIME honestly. Do not launch gamemd.exe, do not use whole-text md.detail disassembly, do not infer runtime values, and do not edit gate or FACT_INDEX files.

Audit the two executor outputs when present:
/home/t628/projects/ra2-campaign-forge/_r335/a/result.txt
/home/t628/projects/ra2-campaign-forge/_r335/b/result.txt

Independently recompute each executor claim with one Python pass over /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv and one pefile pass over /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not trust the executor numbers. Use streaming iteration, never whole-text detail disassembly.

Check at least the following, each with an AGREE or DISAGREE line and the recomputed value:
A1 corpus sha256, PE sha256, physical row count, parse failures.
A2 PE import rows for 0x7e1278, 0x7e1298, 0x7e1190, 0x7e127c and 0x7e1294, with DLL and API names and IAT raw16 values.
A3 decoded rows for the strict bodies 0x7cf77f and 0x7cf6b1, with exact IAT call annotations.
A4 all decoded operand references to the three IAT addresses, with call or other classification.
A5 strict ret-bounded body containing 0x7cd885, exact range, row count, direct calls, EAX and ECX writes, and whether EAX from 0x7cd93c reaches a field-0x50 store or named config path.
B1 complete import rows from 0x7e1270 through 0x7e12ac and every decoded call row to any of those IAT VAs.
B2 feature comparison between the bodies containing 0x7cd885 and 0x7cd87a: displacement 0x50 references, indirect calls through registers or memory, direct call targets.
B3 PE raw anchors at 0x7e1278, 0x7e1298, 0x7e1190, 0x7cf78c, 0x7cf6c2, 0x7cf6e0 and 0x7cd885.
B4 verdict support for A H2 and B H2 from the recomputed evidence; if you find a stronger classification, state exact decoded rows and reason.
H1 output hygiene: zero CR, zero backticks in all R335 output files, and honest turn accounting.

Write the audit to /home/t628/projects/ra2-campaign-forge/_r335/audit/AUDIT.md, plain ASCII, no backticks, no carriage returns. Write the audit script under /home/t628/projects/ra2-campaign-forge/_r335/audit/ and keep it for recomputation. Do not write outside _r335/audit. Report the file path and a concise summary when done.
