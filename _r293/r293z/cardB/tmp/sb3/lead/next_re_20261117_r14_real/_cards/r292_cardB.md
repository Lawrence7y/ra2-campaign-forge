# R292 Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r292/r292p/cardB. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns; deliver as soon as reproducible.

Question: What is the static function-body boundary of 0x7c8e17, and how are its arguments passed and stack cleaned at the two MultiplayerGameMode call sites 0x5d5bf9 (push 0x58 then call) and 0x5d67c9? Can static evidence distinguish a cdecl caller-clean from a stdcall callee-clean convention, and can it identify the pushed 0x58 as an allocation size meaning an object of size 0x58 bytes?

Discriminating observations: nearest preceding and following ret around 0x7c8e17 in insn.tsv; the callee body prologue and every ret instruction with its operand; stack-adjustment instructions after each call site before the next ret; all push instructions in the 8 instructions before each call; whether 0x7c8e17 writes its return value to eax and whether callers read eax into [esi+0x38] or [edi+0x38].

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardB.py and cardB.txt.

Deliver all of the following in cardB.txt:

E1 PE SHA256 and insn.tsv row count. State insn.tsv sorted ascending by address. State PE ImageBase.

E2 Locate 0x7c8e17 in insn.tsv. Find nearest preceding ret and all following ret instructions within the next 200 instructions. Quote the first 40 instructions of the body from 0x7c8e17 with addresses, raw bytes, mnemonics, and operands. State the candidate body end based on the first ret that is followed by a non-filler instruction pattern, and list all ret addresses seen.

E3 At call site 0x5d5bf9: quote the 10 instructions before and 6 instructions after with addresses, raw bytes, mnemonics, operands. Identify every push in that window, the call operand, and any add esp or lea esp stack cleanup before the next ret or before [esi+0x38] is written. Do the same for call site 0x5d67c9 and the [edi+0x38] store.

E4 Count all exact call references to 0x7c8e17 in insn.tsv. Among them, count how many are preceded within 8 instructions by push 0x58. List the first 20 such addresses.

E5 Search the whole insn.tsv for the exact byte pattern 68 58 00 00 00 immediately followed within 6 instructions by a call to 0x7c8e17. State total count and whether both 0x5d5bf9 and 0x5d67c9 appear.

E6 Positive controls: exact bytes at 0x5d5bf9 and 0x5d67c9 call instructions from both TSV and PE; eax read after each call into the +0x38 field. Negative controls: off-by-one call operand 0x7c8e18 count zero; a push 0x59 before any call to 0x7c8e17 count zero.

E7 Conclusion: state what static evidence supports about argument passing, stack cleanup convention, and the meaning of 0x58, and explicitly state what cannot be decided without dynamic execution. Do not infer a runtime allocation address or a source-level class name for the 0x58-byte object.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from the measured data. All files LF only, zero CR, zero backticks.
