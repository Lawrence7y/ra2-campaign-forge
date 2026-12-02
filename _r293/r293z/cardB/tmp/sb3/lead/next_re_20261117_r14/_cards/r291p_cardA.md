# R291P Card A - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r291/r291p/cardA. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns; deliver as soon as reproducible.

Question: MultiplayerGameMode +0x38 holds a CCINIClass pointer installed at 0x5d5c23 and 0x5d6826. Do those two sites belong to two distinct construction paths, and if so what are their immediate call sites and initialization differences?

Discriminating observations: nearest-ret function boundaries around each install; immediate call targets within each function; call and jmp references into each function start; whether 0x7c8e17 is an executable call target or only a memory constant; stack and field writes around each install.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardA.py and cardA.txt.

Deliver all of the following in cardA.txt:

E1 PE SHA256 and insn.tsv row count. State insn.tsv sorted ascending by address.
E2 Exact vtable_va classes for 0x7e1af4 and 0x7eee54: class name, vfunc_count, slot0, bases, and PE dword bytes at the vtable addresses. State exact-hit counts and off-by-one negative controls 0x7e1af5 and 0x7eee55.
E3 For install sites 0x5d5c23 and 0x5d6826: nearest preceding and following ret, function start and end, instruction count, all immediate call target addresses inside each function, all direct call/jmp references to each function start from insn.tsv operand text, and raw E8/E9 rel32 references to each function start from the PE bytes. State exact counts.
E4 Whether 0x7c8e17 has any instruction row in insn.tsv, and all exact-operand references to 0x7c8e17 in insn.tsv. Quote the exact instructions around 0x5d67c6 through 0x5d67d5, including push 0x58 before the call, and the store at 0x5d6839. State whether 0x5d5c23 function contains a call to 0x7c8e17 or push 0x58.
E5 Field initialization comparison: list every store to [esi+offset] and [edi+offset] inside each function with address, bytes, mnemonic, operand, and normalized mnemonic sequence from function start through install. State whether the two normalized sequences are identical.
E6 Positive controls: exactly two install sites for 0x7e1af4, exact byte c707f41a7e00 at 0x5d5c23 and c706f41a7e00 at 0x5d6826, both matching PE bytes and TSV bytes. Negative controls: 0x7e1af5 and 0x5c0e51 exact-operand counts are zero.
E7 Conclusion: classify each install path as constructor or reinitializer only from static evidence; state explicitly what remains statically undecidable. Do not infer a runtime allocation address or a source-level field name.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from the measured data. All files LF only, zero CR, zero backticks.
