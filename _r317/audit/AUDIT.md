R317 Static Audit Result

Role: static-auditor, family hy4, model work/cn:hy4flash-free.
Scope: independent verification from PE and decoded TSV only. No gamemd.exe launch. No whole-text detail disassembly. One streaming TSV pass plus bounded PE reads.

Artifacts:
- audit.py: single-run reproducible verifier, emits result.txt.
- result.txt: 71 lines, all evidence and PASS/FAIL markers.
- AUDIT.md: this summary.

Controls:
- SHA256 gamemd.exe, insn.tsv, symbols.json all match corpus anchors (PASS).
- TSV rows 1392706, all rows exactly 4 columns (PASS).
- PE ImageBase 0x400000; 5 sections verified (.text .rdata .data .rsrc .detour) (PASS).
- TSV instruction starts 1392706, zero out-of-order rows.

CARD A H2: AGREE (6/6)
- 0x87cb98: operand hits 4, reads 4, writes 0, raw LE32 4, none at instruction start, raw-backed in .data.
- 0x87cb9c: operand hits 4, reads 4, writes 0, raw LE32 4, none at instruction start, raw-backed in .data.
- 0x87cba4: operand hits 3, reads 3, writes 0, raw LE32 3, none at instruction start, raw-backed in .data.
- Fake neighbors 0x87cb99, 0x87cb9d, 0x87cba5: zero operand hits and zero raw LE32 hits.

CARD B H2: AGREE (6/6)
- 0x7d06be: zero operand-token hits, zero byte-level E8/E9 direct xrefs, zero raw LE32 hits.
- 0x7d1063 and 0x7d33df each contain direct E8 call to thunk 0x7d06e8 (bytes e880f6ffff and e804d3ffff).
- Gates at 0x7d1059 and 0x7d33d5 are cmp dword ptr [0xb782c4], 0 (bytes 833dc482b70000); total such cmp rows is exactly 2.
- Global 0xb782c8 has exactly 4 operand hits; sole write at 0x7d06d2 (mov dword ptr [0xb782c8], eax).
- Fakes 0xb782c5 and 0xb782c9: zero operand hits and zero raw LE32 hits.

CARD C H1: AGREE (9/9)
- push 0x140 bytes 6840010000 at 0x595d04, 0x595d78, 0x595ddb; each followed by direct E8 call to 0x7c8e17 (distances 2, 1, 1 decoded rows).
- Ret-delimited body [0x595cd3, 0x595fa7): 257 decoded rows, preceding row 0x595cd2 is ret, following row 0x595fa7 is ret, exactly three push 0x140.
- Body entry 0x595ce0 has exactly one direct E8 caller at 0x596274.
- Exact E8/E9 xrefs to 0x7c8e17: 2832 E8, 0 E9, total 2832; operand call hits also 2832.
- Fake targets 0x7c8e18 and 0x7c8e16: zero operand call hits and zero byte-level E8/E9 direct xrefs.

Overall: all three cards agree with independently measured evidence. No negative or fake control was nonzero.

Turn accounting: requested budget 80 turns; actual tool-call turns used by this audit are reported in the final agent message (recon 1, scan 1, targeted recheck 1, write script 1, edit 1, run+check 1, read result 1, write summary 1, final validation 1).
