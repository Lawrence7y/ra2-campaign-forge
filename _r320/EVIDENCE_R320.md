# R320 static evidence: setter address materialization and allocator call direction

Questions. Q1: does any static byte route reach threshold setter 0x7cf768 indirectly? H1: its address is materialized as an immediate or in a pointer slot. H2: no materialization exists, so the setter has no static code-address route. Discriminator: exact dword-token census, raw E8/E9 rel32 xrefs and indirect-call windows. Q2: does allocator 0x7c946e tail-call 0x7c9442? H1: yes, shared retry allocator below it. H2: no, the direction is reversed. Discriminator: bounded body disassembly and raw xrefs.

Target SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual 0x3df38d raw size 0x3e0000.

## Q1 verdict: H2, no static materialization

Little-endian dwords for 0x7cf768, 0x7cf762 and fake neighbors 0x7cf769 and 0x7cf767 have zero exact occurrences in .text, .rdata and .data. Raw E8 and E9 rel32 scans find zero references to either accessor; the sole positive xref is the known E8 at 0x7cfbdf to 0x7cfe1c. Executor A found 3084 ff /2 and ff /4 sites across .text, with the nearest to any 0x87c584 token at 0x46f4a6, 0x359fcf away, so zero sites within 64KB and zero dword-slot loads. Exact 0x87c584 tokens remain the five at 0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c and 0x7d339d; the getter is a 5-byte mov at 0x7cf762 followed by ret at 0x7cf767, and the store is a3 84c58700 with opcode at 0x7cf778 and operand token at 0x7cf779.

## Q2 verdict: H2, call direction reversed

Body 0x7c946e is 78 bytes ending at ret c3 0x7c94bb. Its three E8 calls are 0x7c947e to 0x7cd9f5, 0x7c9484 to 0x7cfb13 and 0x7c948d to 0x7cda56; there is no E8 or E9 to 0x7c9442. The separate indirect IAT call ff15 at 0x7c94b3 targets 0x7e1278 and is not an E8 call. Body 0x7c9442 begins with 837c2404e0 and contains e81c000000 at 0x7c944d, calling 0x7c946e; that is a retry allocator above the small allocator, not a shared callee below it. Raw E8 xrefs to 0x7c9442 across .text are exactly 0x7c8e1d and 0x7c943a, and both sites push dword ptr [esp+8] as their final argument.

## Provenance and controls

Free executor 1903 R320A, 23 turns, 6.55 min, no overtime, delivered evidence.py, evidence.json, AUDIT.md and run_output.txt with all self-controls pass. Free executor 1904 R320B, 18 turns, 2.82 min, no overtime, delivered the same four files with all controls pass. Free auditor 1905 R320AUD, 16 turns, 5.85 min, no overtime, independently asserted A1 through B3 PASS and all six controls PASS, and corrected the card's little-endian notation. Lead rule-D in _r320/lead/ruleD.out independently recomputed SHA, PE anchors, all dword censuses, all E8/E9 xrefs, both bounded disassembly windows, both retry xrefs and 26 positive and negative controls; 26 PASS and 0 FAIL after correcting two lead-script predicate errors, none affecting the evidence. No game launch, no whole-text detail scan, no dynamic values, no gate or FACT_INDEX change, no orphan processes.
