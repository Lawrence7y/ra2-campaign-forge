# R310 Card B Executor: reserved slot values and second table

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Question Q2: do the four reserved slot static dwords of the 0x87c2a8 array point into or identify the second table installed at object field +0x50 by the lifecycle body, or do they identify something else? Distinguishing observation: exact little-endian dwords at 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec, the second-table base 0x87cb20 written at 0x7d13fc, and strict-body rows that read or write that base and field +0x50.

One-command evidence discipline: write one Python script _r310/cardB/evidence.py and run it once to emit _r310/cardB/result.txt and _r310/cardB/SUMMARY_B.md in a single invocation. Stream _r281_lead/insn.tsv once, never do whole-text detail disassembly, and use pefile for bounded PE reads.

Verify the same three corpus hashes as Card A and count TSV rows. Under one explicit token-boundary predicate, report every TSV row whose operand contains 0x87cb20 or 0x87cbxx values equal to the four slot dwords, and every TSV row whose operand contains 0x87c2ac, 0x87c2cc, 0x87c2dc or 0x87c2ec. Report strict body rows of 0x7d13f8 through its ret at 0x7d140a, and strict body rows of 0x7d140b through its ret at 0x7d1471. For each preserved dword, report its numeric value, PE file offset and the first byte sequence of its target address if the target is file-backed.

Controls: positive control requires 0x7d13fc mov dword ptr [eax+0x50], 0x87cb20 and 0x7d1403 mov dword ptr [eax+0x14], 1; PE bytes at both addresses must match TSV bytes. Negative control fake addresses 0x87cb21 and 0x87c2ad must produce zero token-boundary operand hits. State all controls as PASS or FAIL.

Verdict format: H1 means the four reserved dwords equal or address the second table identified by the +0x50 write; H2 means they do not. Include VERDICT, raw dword table, all operand rows, body rows, PE anchors, controls and hash checks. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates or FACT_INDEX.
