# R297W Cross-family audit: ret-imm cleanup and PAD vtable RTTI

Round R297W read-only cross-family audit. Do not execute any change to files outside lead/next_re_20261117_r14/_r297w/audit. Do not launch gamemd.exe. Do not use whole-text Capstone detail disassembly.

Audit the two executor deliverables under lead/next_re_20261117_r14/_r297w/cardA and cardB. Their evidence.py, result.txt and SUMMARY files must exist. Independently recompute every numeric claim using the same inputs with your own short script. Write one AUDIT.md in _r297w/audit with numbered checks C1 through C12 and PASS/FAIL per check. One command run, no iterative probing.

Inputs: _r281_lead/insn.tsv, ra2bench/gamemd.exe ImageBase 0x400000, out/reverse/symbols.json. Verify hashes and file sizes before the checks.

Checks:
C1 inputs match the hashes stated in both executor summaries. Report actual hashes.
C2 all direct call rows with source in 0x49db00..0x49e3a9 are enumerated; total calls and unique targets match cardA, and targets are a set of 18 or the real measured count.
C3 first ret after each of the 18 targets is c2 imm16 or c3, with PE bytes independently confirmed. List every non-c2 target.
C4 every call site has its following three rows enumerated and the count of immediate post-call add esp or lea esp cleanups is independently zero or the real number.
C5 the residual closure computation in cardA is arithmetically correct for the reported imm16 values and call counts. If the card claims closure, verify it; if not, verify the stated differences.
C6 PE E8 displacement checks at call sites and c2 or c3 checks at target rets are non-vacuous. A fake E8 and a fake c2 address must not match.
C7 cardB reads dwords at 0x7e5c24 minus 4 and 0x7e5c04 minus 4 correctly from PE .rdata; report the two RTTI pointers and two slot0 dwords.
C8 symbols.json lookup strings for the two RTTI pointers are exact and present, or explicitly absent. No guessed demangling is accepted.
C9 the slot0 target sets at the two vtables are measured against the known set 0x49ee10, 0x49f040, 0x49eff0, 0x49efa0; report counts and whether sets are identical.
C10 all four slot0 targets exist as TSV rows with matching PE bytes at their first instruction.
C11 fake vtable address 0x7e5c08 and fake RTTI pointer controls are non-vacuous and do not match the claimed set or symbol.
C12 verdict calibration: cardA claims no full CFG closure unless modeled; cardB claims structural RTTI distinction, not runtime object construction or execution order. Fail this check if either overclaims.

Use at most 50 turns and finish in a single delivery. Requested budget 8 minutes. Report all tool or parse failures explicitly.
