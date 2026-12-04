# R300 Card A static loops
Question: for the VA range 0x87bf50..0x87c1d0, do the runtime init loop at 0x7cb390..0x7cb3ab and the second loop based at 0x87bf60 fill one object array or two distinct structures?
You must answer with H1 one shared object array or H2 two distinct structures, or H3 indeterminate, and give the discriminating observation.
Work only statically on ra2bench/gamemd.exe and the existing reverse-engineering TSV. Do not launch gamemd.exe and do not infer runtime values.
Do one consolidated command that outputs all evidence, statistics, sha256, positive and negative controls. Use disasm_lite for any linear scan; enable detail only for hit addresses.
Produce _r300/cardA/result.txt and SUMMARY_A.md under the project root. Include:
1 PE imagebase and section mapping for VAs 0x87bf50, 0x87bf60, 0x87c1b0, 0x87c1d0 with raw offsets and bytes.
2 Disassembly of loop at 0x7cb390..0x7cb3ab and of the second loop based at 0x87bf60, including exact CFG fallthrough or jumps, base pointers, strides, bounds, destinations, and any vptr or slot writes.
3 Direct cross references to each base address from the TSV, with exact addresses and instruction lines.
4 Positive control: a known stride-0x20 TSV table or loop. Negative control: an address 0x20 bytes before the first base and one after the final bound.
5 Explicit ruling with byte anchors and whether the second loop is part of the same initialization pass, a distinct structure pass, or cannot be separated statically.
Report task id and actual turns at the end. No backticks anywhere in the card or outputs.
