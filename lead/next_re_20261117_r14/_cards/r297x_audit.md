# R297X Cross-family audit: PAD vtable byte arrays and vptr-store contexts

Read-only audit of R297X cardA and cardB outputs. You may read files under lead/next_re_20261117_r14/_r297x/ and the static inputs they name. Do not edit any file and do not launch gamemd.exe.

Check all of the following and print a compact PASS or FAIL for each:
C1 cardA verifies the exact sha256 of _r281_lead/insn.tsv and ra2bench/gamemd.exe.
C2 cardA vptr immediate census counts exactly the rows whose operands contain each of 0x7e5c24, 0x7e5c04, 0x7e5bc4 and 0x7e5be4.
C3 cardA [esi+disp] write lists are limited to the printed next 24 rows and stop at the first enclosing ret.
C4 cardA direct callers are derived from E8 displacement targets equal to a computed function start, and raw bytes are checked against the PE.
C5 cardA positive controls 0x49ee16 and 0x49eff6 show the expected C7 06 immediate stores; negative control 0x49ee17 does not.
C6 cardB selects exactly four symbols.json records with the requested vtable_va values and prints all seven vfuncs for each.
C7 cardB PE reads use the real PE section table; each 32-byte vtable span is in .rdata and all slot dwords are in .text.
C8 cardB reports per-vtable symbol match counts out of seven and a full cross-vtable shared-slot matrix.
C9 cardB verdict distinguishes PE/symbol mismatch from genuine shared-array identity.
C10 both summary files state a single H1 or H2 verdict and contain no runtime, constructor-execution, or dynamic-dispatch claim.

Then print D1: recompute independently from the PE and symbols.json the four seven-slot arrays and the cross-vtable shared-slot count. Print D2: independently count exact operand-token hits for the four immediates in insn.tsv in one pass. Print D3: list any arithmetic or hash errors found. Do not use any backticks in card-facing files. Requested budget 80 turns.