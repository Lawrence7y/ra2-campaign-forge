# R484 Card A · slot-level function-pointer table forensic

## Method and scope

Static only on ra2bench/gamemd.exe, image base 0x400000, no execution of gamemd.exe. 
pefile supplies sections; capstone disasm_lite sweeps .text in overlapped 64 KiB chunks 
(instructions scanned: 1145144). detail=True was opened only on the 33 slot targets. 
E8/E9 references are confirmed by the leading opcode byte at the instruction file offset. 
File sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; script sha256 bbd8e9bb9d90f80a3a57e2dc959f89ef8c29a714980fd6848f7386e7079468c1.

## Slot runs

- base 0x7e8b38 at file offset 0x3e8b38 in .rdata: first 16 bytes 600241000003410010034100d0274d00. 
  slot_count 25, stop reason left_text ({'va': '0x8007d0', 'section': '.rdata', 'value': '0x8007d0'}). 
  first target 0x410260 in .text, last target 0x4d28d0 in .text. 
  Inbound: E8/E9 to base 0, lea to base 0, mov immediate to base 4, 
  raw dword xref .rdata 0 / .data 0, E8/E9 hits onto slot targets 8 across 4 distinct targets.
  Prologue classes: other_or_invalid=4, push_ebx=3, ret_like=18.
- base 0x7e8b1c at file offset 0x3e8b1c in .rdata: first 16 bytes e0054100f00541000006410010024100. 
  slot_count 6, stop reason left_text ({'va': '0x800768', 'section': '.rdata', 'value': '0x800768'}). 
  first target 0x4105e0 in .text, last target 0x410230 in .text. 
  Inbound: E8/E9 to base 0, lea to base 0, mov immediate to base 4, 
  raw dword xref .rdata 0 / .data 0, E8/E9 hits onto slot targets 48 across 2 distinct targets.
  Prologue classes: other_or_invalid=3, ret_like=3.
- base 0x7e8b14 at file offset 0x3e8b14 in .rdata: first 16 bytes 8005410000078000e0054100f0054100. 
  slot_count 1, stop reason left_text ({'va': '0x800700', 'section': '.rdata', 'value': '0x800700'}). 
  first target 0x410580 in .text, last target 0x410580 in .text. 
  Inbound: E8/E9 to base 0, lea to base 0, mov immediate to base 4, 
  raw dword xref .rdata 0 / .data 0, E8/E9 hits onto slot targets 0 across 0 distinct targets.
  Prologue classes: ret_like=1.
- base 0x7e8b0c at file offset 0x3e8b0c in .rdata: first 16 bytes 90054100e80680008005410000078000. 
  slot_count 1, stop reason left_text ({'va': '0x8006e8', 'section': '.rdata', 'value': '0x8006e8'}). 
  first target 0x410590 in .text, last target 0x410590 in .text. 
  Inbound: E8/E9 to base 0, lea to base 0, mov immediate to base 4, 
  raw dword xref .rdata 0 / .data 0, E8/E9 hits onto slot targets 0 across 0 distinct targets.
  Prologue classes: ret_like=1.

## Contiguity of the two primary bases

- 0x7e8b38: 25 slots, aligned True, consecutive True, first 0x7e8b38 last 0x7e8b98. 
  before 0x7e8b34 = 0x800768 in .rdata; after 0x7e8b9c = 0x8007d0 in .rdata. 
  16 bytes ending at base 10024100200241003002410068078000; 16 bytes from base 600241000003410010034100d0274d00. 
  16 bytes ending after run 300541004005410070054100d0284d00; 16 bytes starting after run d0078000602d4d00b0294d00c02b4d00.
- 0x7e8b1c: 6 slots, aligned True, consecutive True, first 0x7e8b1c last 0x7e8b30. 
  before 0x7e8b18 = 0x800700 in .rdata; after 0x7e8b34 = 0x800768 in .rdata. 
  16 bytes ending at base 90054100e80680008005410000078000; 16 bytes from base e0054100f00541000006410010024100. 
  16 bytes ending after run 00064100100241002002410030024100; 16 bytes starting after run 68078000600241000003410010034100.

## Controls

- Positive: IAT entries 372; entries pointing into .text 0; API thunks (call/jmp dword ptr [IAT]) 2758; ff15 byte-pattern thunks into import RVAs 3458; valid True. 
  sample 0x401422 call dword ptr [0x7e1208] bytes ff1508127e008bf0 iat 0x7e1208
  sample 0x401463 call dword ptr [0x7e1300] bytes ff1500137e008bfb iat 0x7e1300
  sample 0x407566 call dword ptr [0x7e11f4] bytes ff15f4117e0033f6 iat 0x7e11f4
  sample 0x407610 call dword ptr [0x7e11f8] bytes ff15f8117e003bc6 iat 0x7e11f8
  sample 0x40762c call dword ptr [0x7e11fc] bytes ff15fc117e0085c0 iat 0x7e11fc
  sample 0x407642 call dword ptr [0x7e1200] bytes ff1500127e005056 iat 0x7e1200
  sample 0x40764f call dword ptr [0x7e1204] bytes ff1504127e008d4c iat 0x7e1204
  sample 0x407728 call dword ptr [0x7e11ec] bytes ff15ec117e008bce iat 0x7e11ec
  sample 0x407740 call dword ptr [0x7e11ec] bytes ff15ec117e008b47 iat 0x7e11ec
  sample 0x40774d call dword ptr [0x7e11f0] bytes ff15f0117e008b57 iat 0x7e11f0
- Negative: strict COL count 205, strict TypeDescriptor count 205, pool 49150, filter rejected 1025, samples 8, samples looking like a function table 0.
  sample 0x808ba0 first dword 0x0 (None), run 0, E8/E9 inbound 0, raw xref 1, table-like False
  sample 0x7e7f48 first dword 0x4b4c80 (.text), run 12, E8/E9 inbound 0, raw xref 0, table-like False
  sample 0x7f9d6c first dword 0x71736142 (None), run 0, E8/E9 inbound 0, raw xref 1, table-like False
  sample 0x7f8ab4 first dword 0x11d088d2 (None), run 0, E8/E9 inbound 0, raw xref 0, table-like False
  sample 0x7fb478 first dword 0x7fb0c8 (.rdata), run 0, E8/E9 inbound 0, raw xref 0, table-like False
  sample 0x7fe6c0 first dword 0x81e7d0 (.data), run 0, E8/E9 inbound 0, raw xref 1, table-like False
  sample 0x7fb448 first dword 0x817b90 (.data), run 0, E8/E9 inbound 0, raw xref 1, table-like False
  sample 0x7e71c8 first dword 0xffffffc8 (None), run 0, E8/E9 inbound 0, raw xref 0, table-like False

## Final classification per base

- 0x7e8b38: function_pointer_table_base; hand_written_or_compiler_callback_array__not_strict_msvc_rtti_vtable. Discriminating observation: slot_count=25; stop=left_text; e8e9_to_base=0; lea_to_base=0; mov_imm_to_base=4; raw_dword_xref_rdata=0; raw_dword_xref_data=0; strict_col_linked=False; before_dword=0x800768(.rdata) after_dword=0x8007d0(.rdata)
  at base-4 0x800768, strict COL linked False (global strict COL count 205).
- 0x7e8b1c: function_pointer_table_base; hand_written_or_compiler_callback_array__not_strict_msvc_rtti_vtable. Discriminating observation: slot_count=6; stop=left_text; e8e9_to_base=0; lea_to_base=0; mov_imm_to_base=4; raw_dword_xref_rdata=0; raw_dword_xref_data=0; strict_col_linked=False; before_dword=0x800700(.rdata) after_dword=0x800768(.rdata)
  at base-4 0x800700, strict COL linked False (global strict COL count 205).
- 0x7e8b14: not_a_function_table_single_or_data_pointer; data_pointer_or_single_function_pointer_not_a_table. Discriminating observation: slot_count=1; stop=left_text; e8e9_to_base=0; lea_to_base=0; mov_imm_to_base=4; raw_dword_xref_rdata=0; raw_dword_xref_data=0; strict_col_linked=False
  at base-4 0x8006e8, strict COL linked False (global strict COL count 205).
- 0x7e8b0c: not_a_function_table_single_or_data_pointer; data_pointer_or_single_function_pointer_not_a_table. Discriminating observation: slot_count=1; stop=left_text; e8e9_to_base=0; lea_to_base=0; mov_imm_to_base=4; raw_dword_xref_rdata=0; raw_dword_xref_data=0; strict_col_linked=False
  at base-4 0x8006d0, strict COL linked False (global strict COL count 205).

Static evidence cannot definitively separate a compiler-generated callback/vtable 
with RTTI disabled from a hand-written callback array. Missing evidence: runtime 
object identity and whether [eax+8] indexes this array; compiler RTTI flags; 
runtime memory state of the bracket dword; constructor call graph proving compiler 
vptr installation. Strict MSVC COL/TypeDescriptor structures exist globally but none is linked at any of the four base-minus-four dwords.

## Self-check

all_pass=True (16/16). No file outside _r484/cardA was written. 
Rerun: python3 _r484/cardA/forensic.py
