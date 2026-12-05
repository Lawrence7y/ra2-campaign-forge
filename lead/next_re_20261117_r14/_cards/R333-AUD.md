R333 independent audit of Q1 and Q2

Static-only audit task on t628. Requested harness turns: 80. Report actual harness turns and any OVERTIME honestly. Do not launch gamemd.exe, do not use whole-text md.detail disassembly, do not infer runtime values, and do not edit gate or FACT_INDEX files.

Audit the two executor outputs when present:
/home/t628/projects/ra2-campaign-forge/_r333/a/result.txt
/home/t628/projects/ra2-campaign-forge/_r333/b/result.txt

Independently recompute each executor claim with one Python pass over /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv and one pefile read of /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not trust the executor numbers. Use streaming iteration, never whole-text detail disassembly.

Check at least the following, each with an AGREE or DISAGREE line and the recomputed value:
A1 corpus sha256, PE sha256, physical row count, parse failures.
A2 exact row at 0x7cd87a and the push-call-pop sequence at 0x7cd872 through 0x7cd879.
A3 strict ret-bounded body of 0x7cd93c, row count and direct calls.
A4 all decoded direct call sites into 0x7cd93c and all EAX or ECX writes between 0x7cd874 and 0x7cd87a.
A5 strict ret-bounded body of 0x7d1386, row count and argument uses.
B1 all decoded operand references for globals 0x87c584, 0xb78b9c, 0xb782c4 with read or write classification and counts.
B2 PE section and raw32 for the three globals; special case 0x7e1278 as positive control.
B3 direct call sites into 0x7c9442 and 0x7c946e and any global references in their strict bodies.
B4 verdict support for Q1 and Q2 from the recomputed evidence.
H1 output hygiene: zero CR, zero backticks in all R333 output files, and honest turn accounting.

Write the audit to /home/t628/projects/ra2-campaign-forge/_r333/audit/AUDIT.md, plain ASCII, no backticks, no carriage returns. Write the audit script under /home/t628/projects/ra2-campaign-forge/_r333/audit/ and keep it for recomputation. Do not write outside _r333/audit. Report the file path and a concise summary when done.
