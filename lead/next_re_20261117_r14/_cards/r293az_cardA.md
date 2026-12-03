# R293AZ Card A - hy4flash-free - exec - 80 turns

Static-only forensic task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts, card text, or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293az/cardA. Use ONE Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: Inside gamemd.exe, is the 55-entry pointer table at 0x7e1964 a genuine virtual-function table bound to concrete constructor writes and indirect call sites, or does the evidence only support an inert data array? Which observation distinguishes the candidates: a constructor write of 0x7e1964 into a per-object field (this+0 style) plus indirect calls via offsets 0x48/0x58/0x60/0x70 whose target slots are in this table, versus no such writes or only unrelated direct code-address calls.

Baseline:
- ra2bench/gamemd.exe sha256 must equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 must equal 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE ImageBase 0x400000, .text VA 0x401000 off 0x1000 raw 0x3e0000 vsize 0x3df38d, .rdata VA 0x7e1000 off 0x3e1000.
- insn.tsv is tab-separated with no header, columns addr hex-no-prefix, raw bytes hex, mnemonic, operands.

Deliver all of the following in one script and one output file cardA.txt:
A1. Re-derive the 55 consecutive .text pointers from 0x7e1964..0x7e19f0 (stop at 0x7e1a40 which is outside .text). Print each slot offset, VA, target, and verify all 55 targets are inside .text.
A2. Exhaustively scan the raw file for imm32 writes of the literal 0x7e1964 (pattern c7 05 / c7 4x / c7 4[0-7] etc, or any ModRM store form) and list each write site VA, instruction bytes from insn.tsv when available, enclosing function by nearest preceding push ebp / ret boundary from insn.tsv, and whether its destination is an absolute global or a stack/base-register-relative field. Use pefile to map VA to file offset.
A3. From insn.tsv, find every indirect call whose operand is one of call [reg+0x48], call [reg+0x58], call [reg+0x60], call [reg+0x70] (Intel syntax like call [eax+0x60] or AT&T-like call *0x60(%eax); accept both). Group by offset and reg, count, and list up to 20 example VAs with bytes and operands.
A4. Specifically re-disassemble (capstone detail only at individual addresses, never whole section) the three candidates around 0x5be130..0x5be140 to verify the instruction sequence mov edx,[ebp]; mov ecx,ebp; call [edx+0x60], and report exact bytes and addresses.
A5. Cross-check whether any of the 55 slot target VAs equal the literal target of those indirect call sites (statically unknowable, but report whether the table contains functions like 0x565bc0 at slot 0x60 and 0x5bda80 at slot 0x48). Compute the overlap of slot target set with all direct E8 call targets inside insn.tsv.
A6. Positive control: verify the script can find the known direct imm32 write at 0x5be0ad of 0x7e1964. Negative control: search for writes of 0x7e1965 (misaligned) and report zero or explain any hits. Print self-check PASS/FAIL lines.

All numbers must be measured. Report sha256 of gamemd.exe, insn.tsv, and cardA.py itself. Output final file _r293/r293az/cardA/EVIDENCE_R293AZ.md and raw cardA.txt.
