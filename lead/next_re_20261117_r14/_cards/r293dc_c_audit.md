# R293DC Audit Card - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Do not start gamemd.exe. Do not modify any file under _r293. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in card, scripts, or output. Use ONE Bash command to emit all audit evidence and checks in a single pass. Deliver as soon as reproducible.

You are auditing the R293DC exec cards' claims about the seven MultiplayerGameMode Initializer vtable entries in out/reverse/symbols.json. The exec cards are at:
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/r293dc_a_init_vtables.md
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/r293dc_b_init_vfunc_bodies.md
Their outputs, if present, are at _r293/r293dc_cardA/cardA.txt and _r293/r293dc_cardB/cardB.txt. Audit against the raw PE and insn.tsv, not against the exec outputs alone.

Read-only corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv (4 tab-separated columns address bytes mnemonic operand). Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000. Symbols: /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json. Tools: python3, pefile. Anti-OOM: scan TSV text rows only; no whole-.text detail disassembly.

Audit sections (each must print PASS or FAIL with the exact numbers):
A1. For all seven classes in symbols.json whose names contain Initializer and MultiplayerGameMode (including the base), print declared vtable_va, col_va, and the two vfuncs. Verify vfunc_count == 2 for each. Compare with the declarations in the A card text; report any discrepancy.
A2. Using pefile, read dword[vtable_va+0], dword[vtable_va+4], dword[vtable_va-4] for each of the seven. Verify the two slot dwords equal the declared vfuncs and the -4 dword equals col_va. Report seven PASS/FAIL lines.
A3. Verify the RTTI name string for each: dword[col+0xc] should equal type_descriptor_va, and dword[type_descriptor+8] points to a name string containing the class distinctive token (FreeForAll, MPCooperative, MultiplayerBattle, MultiplayerManBattle, MultiplayerSiege, UnholyAlliance, or InitializerBase). Report seven PASS/FAIL lines with the extracted name strings.
A4. Verify the seven vtable_va are pairwise distinct and the seven (slot0,slot1) pairs are pairwise distinct. Report the set sizes and any collision.
A5. For the 12 non-base vfunc addresses, verify each exists as a row in insn.tsv and that the 12 addresses are distinct. Report counts.
A6. Extract bodies up to first ret for the 12 non-base vfuncs using insn.tsv increasing-address order. Compute a normalized-body hash: replace every operand token of the form 0xNNNNNNNN with IMM, keep mnemonics and register names, join with newline, sha256. Report the 12 hashes and group sizes. Verify whether any two distinct vfunc addresses share a normalized hash. Report PASS (if grouping matches the B card verdict) or FAIL with the discrepancy.
A7. Verify the B card negative controls: 0x5d8900 and 0x5d88b0 exist in insn.tsv and are not equal to any of the 12 vfunc addresses. Report PASS/FAIL.

Self-check: print sha256 prefix of insn.tsv and gamemd.exe, row count, output line count, backtick count in output equal to 0, CR count equal to 0, and a final summary table of A1 through A7 PASS/FAIL counts. Do not write any result file; print all output to stdout.
