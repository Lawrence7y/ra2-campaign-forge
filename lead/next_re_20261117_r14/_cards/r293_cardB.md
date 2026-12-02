# R293 Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r293/r293p/cardB. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns and deliver as soon as reproducible.

Question: What are the exact static function-body boundaries and argument-flow relationships among 0x7c8e17, 0x7c9442, 0x7c946e, and 0x7d06e8? Do the bytes and control flow support the claim that 0x7c9442 is a heap-allocation wrapper that first tries a free-list path through 0x7c946e and falls back to 0x7d06e8?

Discriminating observations: nearest preceding ret and first ret after each of the four entry addresses; full instruction sequences with raw bytes for the four bodies up to their first ret; which body reads and forwards [esp+4] and [esp+8] to the next callee; exact call-reference counts to each address from insn.tsv; whether a push 0x58 is read as an allocation size by 0x7c9442 and how the flag value 1 is propagated; whether 0x7c946e and 0x7d06e8 return eax values that are tested by 0x7c9442.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardB.py and cardB.txt.

Deliver all of the following in cardB.txt:

E1 PE SHA256, image base, section count, insn.tsv row count, ascending-address assertion, and exact 6-instruction byte sequence at 0x7c8e17 from PE and TSV.

E2 For each of 0x7c8e17, 0x7c9442, 0x7c946e, and 0x7d06e8: list nearest preceding ret address, first ret at or after the entry, instruction count in that interval, and exact raw bytes plus disassembly line for that ret. State whether any entry lies inside another body under this first-ret boundary rule.

E3 Quote the full instruction sequence of 0x7c9442 from entry through its first ret with addresses, raw bytes, mnemonics, operands. Identify every call to 0x7c946e and 0x7d06e8 in that sequence, and every push or stack read that feeds them. State which registers or stack slots carry the size and flag.

E4 Quote the full instruction sequence of 0x7c946e from entry through its first ret with addresses, raw bytes, mnemonics, operands. State whether it reads a size argument, uses a free-list head or global variable, updates that variable, and what it returns in eax.

E5 Quote the full instruction sequence of 0x7d06e8 from entry through its first ret with addresses, raw bytes, mnemonics, operands. State its argument reads and return handling.

E6 Exact call-reference counts to each of the four entry addresses from insn.tsv. Positive control: 0x7c8e17 references include 0x5d5bf9 and 0x5d67c9. Negative controls: off-by-one call operands 0x7c8e18, 0x7c9443, 0x7c946f, 0x7d06e9 have zero references. State whether overlaps or tail-call aliases are observable statically.

E7 Conclusion: state precisely what static evidence establishes about the chain and what remains undecidable, including heap state, actual size interpretation, and return values at runtime. Do not claim runtime allocation addresses or source-level C++ operator names beyond a cautious operator-new-style interpretation.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from the measured data. All files LF only, zero CR, zero backticks.

After writing cardB.py and cardB.txt, run cardB.py once and report its PASS and FAIL counts in the final response.