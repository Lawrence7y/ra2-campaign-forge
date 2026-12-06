# R487 Card B forensic summary

Static-only analysis of gamemd.exe; SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
All numbers below are measured by forensic.py in this directory.

## Slot-copy methods
Method 0x4104c0 decoded 9 instructions.
  write 0x4104cc 8911 dest=[ecx] source=edx kind=register
  write 0x4104d4 895104 dest=[ecx++0x4] source=edx kind=register
  write 0x4104dd 895108 dest=[ecx++0x8] source=edx kind=register
  source is 0x7e8b1c: False; source is 0x7e8b38: False; source is dword load: False
Method 0x4104f0 decoded 18 instructions.
  write 0x410508 8932 dest=[edx] source=esi kind=register
  write 0x41050d 897204 dest=[edx++0x4] source=esi kind=register
  write 0x410514 894a08 dest=[edx++0x8] source=ecx kind=register
  source is 0x7e8b1c: False; source is 0x7e8b38: False; source is dword load: False
Method 0x410540 decoded 18 instructions.
  write 0x410558 8932 dest=[edx] source=esi kind=register
  write 0x41055d 897204 dest=[edx++0x4] source=esi kind=register
  write 0x410564 894a08 dest=[edx++0x8] source=ecx kind=register
  source is 0x7e8b1c: False; source is 0x7e8b38: False; source is dword load: False
Method 0x410220 decoded 3 instructions.
Method 0x410230 decoded 7 instructions.
Function 0x410220 decoded 3 instructions.
Function 0x410230 decoded 7 instructions.

## Linear scan
Scanned 4060045 bytes of .text in 62 chunks of at most 65536 bytes; 1197426 instructions decoded.
Constant 0x7e8b38: 6 instruction hits, 3 raw-dword hits in .text, 8 raw occurrences across all sections.
Constant 0x7e8b1c: 6 instruction hits, 3 raw-dword hits in .text, 8 raw occurrences across all sections.
Function-sized windows with hits: {"0x7e8b38": [{"window": "0x4d1400", "addresses": ["0x4d140e"]}, {"window": "0x4d1600", "addresses": ["0x4d1663"]}, {"window": "0x4d2400", "addresses": ["0x4d255c"]}], "0x7e8b1c": [{"window": "0x4d1400", "addresses": ["0x4d1414"]}, {"window": "0x4d1600", "addresses": ["0x4d1669"]}, {"window": "0x4d2400", "addresses": ["0x4d2562"]}]}
8-instruction windows containing both constants: 21
Moves of a table constant into [reg+disp] slot: 18
Per-chunk coverage and resync are recorded in evidence.json.

## Installers
Installer 0x4d0860 decoded 78 bytes, reached ret: True, pointer-receiving bases: esi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d08b0 decoded 201 bytes, reached ret: True, pointer-receiving bases: esi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d09d7 decoded 256 bytes, reached ret: False, pointer-receiving bases: esi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d0c44 decoded 256 bytes, reached ret: False, pointer-receiving bases: esi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d0ef4 decoded 255 bytes, reached ret: False, pointer-receiving bases: edi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d13e1 decoded 256 bytes, reached ret: False, pointer-receiving bases: esi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d1654 decoded 256 bytes, reached ret: False, pointer-receiving bases: edi.
  slot +0/+4/+8/+c accesses by those bases: 0
Installer 0x4d2544 decoded 253 bytes, reached ret: False, pointer-receiving bases: edi.
  slot +0/+4/+8/+c accesses by those bases: 0

## Controls
Positive controls: [{"address": "0x4d140e", "constant": "0x7e8b38", "instruction_hit_count": 6, "raw_hit_count": 3, "dword_reference_count_all_sections": 8}, {"address": "0x4d1414", "constant": "0x7e8b1c", "instruction_hit_count": 6, "raw_hit_count": 3, "dword_reference_count_all_sections": 8}]
Random negative controls: [{"address": "0x771cb8", "window": ["0x771c98", "0x771cd8"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x497244", "window": ["0x497224", "0x497264"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x41afcc", "window": ["0x41afac", "0x41afec"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x4f1e44", "window": ["0x4f1e24", "0x4f1e64"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x4d1278", "window": ["0x4d1258", "0x4d1298"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x4de2a0", "window": ["0x4de280", "0x4de2c0"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x561aec", "window": ["0x561acc", "0x561b0c"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}, {"address": "0x535f48", "window": ["0x535f28", "0x535f68"], "raw_target_occurrences_in_window": 0, "scan_hit_addresses_in_window": 0}]
Internal swapped negative control: {"original_constant": "0x7e8b1c", "swapped_constant": "0x7e8b1d", "swapped_instruction_hits": 0, "swapped_raw_hits": 0, "total_swapped_hits": 0}
Self-tests: 188 passed, 0 failed.

## Verdict
- Found 21 8-instruction windows containing both constants; all are the installer four-slot sequences.
- Some instruction moves a table constant into [reg+disp]; see scan.
- 0x4104c0 loads three global dwords into [this+0], [this+4], [this+8]; sources are 0x887680/0x887684/0x887688, not either table constant.
- 0x4104f0 and 0x410540 call dword ptr [eax+0x48] on the source object and copy the returned object's +0/+4/+8 into the destination object's +0/+4/+8; no cross-table copy is performed.
- The four installer bodies write all four constants into consecutive slots of a single base register in each body.
- LIMIT: The only static co-occurrence of the two table constants in one 8-instruction window is the installer sequence that writes both into adjacent slots of the same object; no separate co-load for interface dispatch exists.
- LIMIT: No slot-copy method copies from one table pointer to the other; 0x4104c0 uses independent global dwords, 0x4104f0/0x410540 copy between two objects through an indirect method.
- LIMIT: Installers install both constants into adjacent slots of the same object, which is consistent with one object exposing two table views but does not prove pointer identity of the tables themselves.
- RUNTIME-ONLY: Whether the two interface pointers alias to a single allocation or are separately allocated per object.
- RUNTIME-ONLY: Whether the pointer stored at [this+0] and the pointer stored at [this+4] share the same underlying object at runtime.
No class names or runtime types are asserted.
