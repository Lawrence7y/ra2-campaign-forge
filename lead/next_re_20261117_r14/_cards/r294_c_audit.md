# R294 Audit Card - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Do not start gamemd.exe. Do not modify any file under _r294. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in card, scripts, or output. Use ONE Bash command to emit all audit evidence and checks in a single pass. Deliver as soon as reproducible; do not spend turns on single-point exploratory commands.

You are auditing the R294 exec cards about the initializer bracket (0x5d7cd6, 0x5d7e49]. Cards:
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/r294_a_callgraph.md
- /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/r294_b_rtti_strings.md
Expected outputs: _r294/r294_cardA/cardA.txt and _r294/r294_cardB/cardB.txt. Audit against the raw PE and insn.tsv, not against the exec outputs alone. If an exec output is missing, report MISSING rather than guessing.

Read-only corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv. Column order is address, bytes, mnemonic, operand separated by tabs. Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, image base 0x400000. Tools: python3, pefile. Anti-OOM: scan TSV as text rows; no whole-.text detail disassembly.

Audit sections, each must print PASS or FAIL or UNPROVEN with exact numbers:
A1. Independently stream insn.tsv and extract all rows in (0x5d7cd6, 0x5d7e49] whose operand contains any of 0x7b4630, 0x830bcc, 0x830bd8, 0x830be4, 0x830bec, 0x830bf4 with exact whole-value matching. Verify there are exactly six call 0x7b4630 rows and exactly five push rows for the five string addresses, each string address exactly once. Verify the derived vtable stores 0x7eee80, 0x7eee8c, 0x7eee98, 0x7eeea4, 0x7eeeb0, 0x7eeebc each still appear exactly once in the same bracket. Report counts and exact addresses.
A2. Independently use pefile to read the NUL-terminated strings at VAs 0x830bcc, 0x830bd8, 0x830be4, 0x830bec, 0x830bf4, print exact ASCII strings and their PE section names. Verify none is empty and all five are distinct. Report PASS or FAIL.
A3. Independently recover RTTI chains for vt 0x7eee74, 0x7eee80, 0x7eee8c, 0x7eee98, 0x7eeea4, 0x7eeeb0, 0x7eeebc: vt-4 is COL, COL+12 is td, td+8 is the inline name. Verify each td first dword equals 0x56413f2e and all seven names are distinct. Report exact names.
A4. Independently verify the card B push-string-to-vtable-name mapping if and only if the strings are class names. List all five mappings with exact string and name. Verify each derived vt 0x7eee80/8c/98/a4/b0/bc has at most one associated push string; the base 0x7eee74 must NOT be matched by any push string. Report PASS, FAIL, or UNPROVEN for the five mappings and distinctness.
A5. Independently test direct callers of the bracket function: stream insn.tsv once for any call or jmp operand containing the function entry claimed by card A, as a whole immediate. Verify the exact direct-hit count claimed by card A. If zero, report that direct static caller evidence is absent; if card A claims an outside caller but no direct hit exists, report FAIL. Note explicitly that register-indirect calls cannot be resolved statically.
A6. Semantic boundary check, report as PASS or FAIL with concise rationale: a stack-slot store of a derived vtable value plus a push of a class-name string plus a call 0x7b4630 is NOT proof of runtime object construction or vptr installation. State whether either exec card overreaches into runtime claim. Do not infer runtime behavior.

Self-check: print sha256 prefixes of insn.tsv and gamemd.exe, TSV row count, output line count, backtick count 0, CR count 0, and a final summary table of A1 through A6 counts of PASS, FAIL, UNPROVEN, MISSING. Do not write any result file; print all output to stdout.
