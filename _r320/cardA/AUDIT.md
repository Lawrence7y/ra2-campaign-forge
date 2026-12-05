# R320 Card A Audit - Indirect route to arena threshold setter

## Task
Decide H1 (setter 0x7cf768 reached via materialized address / indirect call or jump)
versus H2 (no static materialization; R319 stands, setter unreferenced as code address).

## Exact invocation
cd /home/t628/projects/ra2-campaign-forge
python3 _r320/cardA/evidence.py

One command emits every anchor, hash, token row, xref, instruction row, control result
and the conclusion. The same bytes are persisted to evidence.json and run_output.txt.

## Measured facts
- Binary: ra2bench/gamemd.exe, size 0x49a110, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
- Sections: .text VA 0x401000 RAW 0x1000 RSZ 0x3e0000; .rdata VA 0x7e1000 RAW 0x3e1000 RSZ 0x31000; .data VA 0x812000 RAW 0x412000 RSZ 0x6c000.
- Anchors: getter A1 a184c58700c3 at 0x7cf762; setter body 8b442404...ff35 at 0x7cf768; store a384c58700 at 0x7cf778; positive E8 e838020000 at 0x7cfbdf.
- Token census (little-endian dword, exact byte search, .text/.rdata/.data):
  - setter 0x7cf768: 0 hits.
  - getter 0x7cf762: 0 hits.
  - global 0x87c584: 5 hits, all in .text at 0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c, 0x7d339d (raw 0x3c9475, 0x3cf763, 0x3cf779, 0x3d0f9c, 0x3d339d). These are displacement bytes inside A1/A3 instructions, not standalone pointer slots.
  - negatives 0x7cf769, 0x7cf767, 0x87c585: 0 hits each.
- E8/E9 rel32 scan: exactly one watched xref, E8 at 0x7cfbdf targeting 0x7cfe1c (positive control). Zero E8/E9 target 0x7cf768, 0x7cf762, or 0x87c584. Wrong target 0x7cfe1d: 0 hits.
- Indirect call/jump (ff /2 and ff /4): decoded on real instruction boundaries by one disasm_lite pass over .text (155215 rows, detail=False). Total 3084 sites, VA range 0x4012ef..0x46f4a6. Nearest site to any 0x87c584 token is 0x46f4a6, distance 0x359fcf (about 3.5 MB), far beyond the 64KB window. Sites within 64KB of any token hit: 0. A nearest-site display control at 0x46f4a6 (ff1594147e00, call dword ptr [0x7e1494]) is included with 12 preceding and 4 following decoded rows to prove the context decoder works.
- Dword slot equal to 0x7cf768 or 0x7cf762 followed by code loading that slot: 0.

## Controls
- Positive: E8 at 0x7cfbdf computes target 0x7cfe1c (pass); token a184c58700c3 at 0x7cf762 (pass); store a384c58700 at 0x7cf778 (pass).
- Negative: fake tokens 0x7cf769, 0x7cf767, 0x87c585 all 0 hits; wrong E8 target 0x7cfe1d 0 xrefs. all_pass true.

## Method notes
- disasm_lite used for every scan wider than 64KB (the full .text pass); detail=True never opened.
- Token census is a raw byte search over section buffers (not disassembly dependent), so a missed decode cannot hide a materialized address.
- Indirect sites are filtered by decoded instruction boundaries, not by raw ff byte scan, avoiding operand false positives.
- All numbers are measured by the script; none estimated.

## Conclusion
H2 confirmed. The setter code address 0x7cf768 (and getter 0x7cf762) has no little-endian
dword materialization in .text, .rdata or .data, no E8/E9 rel32 xref, and no indirect
route through a nearby dword slot. R319 stands: the setter is unreferenced as a code address.
