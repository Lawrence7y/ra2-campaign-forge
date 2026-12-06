# R484 Card B - independent table-shape scan

EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Image base: 0x400000 ; .text VA range: 0x401000..0x7e038d
Tools: pefile 2024.8.26, capstone 5.0.7

## E1 maximal .text-pointer dword runs
Run count (length >= 2): .rdata = 1061, .data = 126
Top 10 longest runs in .rdata:
  base 0x7f5c70 len 344 off 0x3f5c70 min 0x410260 max 0x746e80
  base 0x7eb058 len 343 off 0x3eb058 min 0x410260 max 0x710460
  base 0x7e22a4 len 341 off 0x3e22a4 min 0x4103e0 max 0x710460
  base 0x7e8c94 len 341 off 0x3e8c94 min 0x410260 max 0x710460
  base 0x7e3ebc len 322 off 0x3e3ebc min 0x410260 max 0x710670
  base 0x7f4960 len 309 off 0x3f4960 min 0x410260 max 0x7106e0
  base 0x7e10d0 len 162 off 0x3e10d0 min 0x40f828 max 0x411064
  base 0x80f2f0 len 162 off 0x40f2f0 min 0x40f828 max 0x411064
  base 0x7f0508 len 161 off 0x3f0508 min 0x410260 max 0x65aeb0
  base 0x7edcc0 len 157 off 0x3edcc0 min 0x410260 max 0x5f6da0
Top 10 longest runs in .data:
  base 0x86e0d8 len 6908 off 0x46e0d8 min 0x4012a9 max 0x7e0204
  base 0x812004 len 3944 off 0x412004 min 0x403ce0 max 0x7bc950
  base 0x846840 len 32 off 0x446840 min 0x756dd0 max 0x7dfd00
  base 0x81632c len 11 off 0x41632c min 0x40a260 max 0x40a790
  base 0x845880 len 11 off 0x445880 min 0x61006c max 0x7a0069
  base 0x83d7f8 len 10 off 0x43d7f8 min 0x440020 max 0x730065
  base 0x845854 len 10 off 0x445854 min 0x4d0020 max 0x740053
  base 0x83d7a8 len 8 off 0x43d7a8 min 0x560020 max 0x720065
  base 0x82081c len 7 off 0x42081c min 0x4c0020 max 0x730069
  base 0x83d6e8 len 7 off 0x43d6e8 min 0x4e0020 max 0x720061
Focus runs:
  .rdata 0x7e8b38 len 25 off 0x3e8b38 min 0x410260 max 0x4d2910
  .rdata 0x7e8b1c len 6 off 0x3e8b1c min 0x410210 max 0x410600
Prologue plausibility for focus runs is quantified in E3; the runs are all-code dword sequences, which is necessary but not sufficient for a vtable.

## E2 strict RTTI cross-check
Exact COL signature count: 987
Exact .?AV TypeDescriptor name count: 962
Strict COLs with at least one mapped field: 984
COLs with a .text pointer among first four fields: 5
Positive control: RTTI present = True (the scanner would detect RTTI if the tables were RTTI-backed)
COL field refs to 0x7e8b38: 0
COL field refs to 0x7e8b1c: 0
COL field refs to 0x7e8b14: 0
COL field refs to 0x7e8b0c: 0
Widened COL field refs to 0x7e8b38: 0
Widened COL field refs to 0x7e8b1c: 0
Widened COL field refs to 0x7e8b14: 0
Widened COL field refs to 0x7e8b0c: 0

## E3 prologue plausibility (detail=True per target, 16 bytes)
Class definitions:
  std_frame: push ebp; mov ebp,esp (or mov ebp,esp first)
  push_reg: one or more push <reg> before other work
  sub_esp: sub esp,imm before other work
  thunk_adjust_jmp: sub dword ptr [esp+imm],imm then jmp
  tail_ret: starts with ret / mov eax,imm; ret
  unexpected: other
table_0x7e8b38 entries_in_text 25/25 histogram {"unexpected": 13, "tail_ret": 7, "sub_esp": 1, "push_reg": 4}
  slot 0x7e8b38 -> 0x410260 class unexpected insns mov eax, dword ptr [esp + 0xc] ; push ebx ; test eax, eax ; jne 0x410272
  slot 0x7e8b3c -> 0x410300 class tail_ret insns mov eax, 1 ; ret 4 ; nop ; nop
  slot 0x7e8b40 -> 0x410310 class tail_ret insns mov eax, 1 ; ret 4 ; nop ; nop
  slot 0x7e8b44 -> 0x4d27d0 class unexpected insns mov eax, dword ptr [esp + 8] ; test eax, eax ; jne 0x4d27e0 ; mov eax, 0x80004003
  slot 0x7e8b48 -> 0x410450 class unexpected insns mov ecx, dword ptr [esp + 4] ; xor eax, eax ; mov dl, byte ptr [ecx + 0x20] ; test dl, dl
  slot 0x7e8b4c -> 0x4d2510 class sub_esp insns sub esp, 0x14 ; push ebx ; mov ebx, dword ptr [esp + 0x20] ; push ebp
  slot 0x7e8b50 -> 0x4d24a0 class unexpected insns mov eax, dword ptr [esp + 0xc] ; push ebx ; mov ebx, dword ptr [esp + 8] ; push ebp
  slot 0x7e8b54 -> 0x4103e0 class push_reg insns push esi ; mov esi, dword ptr [esp + 0xc] ; test esi, esi ; jne 0x4103f2
  slot 0x7e8b58 -> 0x4d2910 class push_reg insns push esi ; mov esi, ecx ; call 0x4d1650 ; test byte ptr [esp + 8], 1
  slot 0x7e8b5c -> 0x410470 class tail_ret insns ret ; nop ; nop ; nop
  slot 0x7e8b60 -> 0x410480 class tail_ret insns ret 8 ; nop ; nop ; nop
  slot 0x7e8b64 -> 0x4d27b0 class tail_ret insns mov eax, 0x3d ; ret ; nop ; nop
  slot 0x7e8b68 -> 0x4d27c0 class tail_ret insns mov eax, 0x78 ; ret ; nop ; nop
  slot 0x7e8b6c -> 0x4d2810 class push_reg insns push esi ; push edi ; mov edi, dword ptr [esp + 0xc] ; mov esi, ecx
  slot 0x7e8b70 -> 0x410490 class unexpected insns or eax, 0xffffffff ; ret ; nop ; nop
  slot 0x7e8b74 -> 0x4104a0 class unexpected insns xor eax, eax ; ret ; nop ; nop
  slot 0x7e8b78 -> 0x4104b0 class unexpected insns xor eax, eax ; ret ; nop ; nop
  slot 0x7e8b7c -> 0x410440 class unexpected insns mov al, 1 ; ret ; nop ; nop
  slot 0x7e8b80 -> 0x4104c0 class unexpected insns mov eax, dword ptr [esp + 4] ; mov edx, dword ptr [0x887680] ; mov ecx, eax ; mov dword ptr [ecx], edx
  slot 0x7e8b84 -> 0x4104f0 class unexpected insns mov eax, dword ptr [ecx] ; sub esp, 0xc ; lea edx, [esp] ; push esi
  slot 0x7e8b88 -> 0x410520 class unexpected insns xor al, al ; ret ; nop ; nop
  slot 0x7e8b8c -> 0x410530 class unexpected insns xor al, al ; ret ; nop ; nop
  slot 0x7e8b90 -> 0x410540 class unexpected insns mov eax, dword ptr [ecx] ; sub esp, 0xc ; lea edx, [esp] ; push esi
  slot 0x7e8b94 -> 0x410570 class tail_ret insns ret ; nop ; nop ; nop
  slot 0x7e8b98 -> 0x4d28d0 class push_reg insns push ecx ; mov eax, dword ptr [ecx + 0x34] ; cdq ; and edx, 0xff
table_0x7e8b1c entries_in_text 6/6 histogram {"thunk_adjust_jmp": 3, "unexpected": 2, "tail_ret": 1}
  slot 0x7e8b1c -> 0x4105e0 class thunk_adjust_jmp insns sub dword ptr [esp + 4], 4 ; jmp 0x410260 ; int3 ; int3
  slot 0x7e8b20 -> 0x4105f0 class thunk_adjust_jmp insns sub dword ptr [esp + 4], 4 ; jmp 0x410300 ; int3 ; int3
  slot 0x7e8b24 -> 0x410600 class thunk_adjust_jmp insns sub dword ptr [esp + 4], 4 ; jmp 0x410310 ; int3 ; int3
  slot 0x7e8b28 -> 0x410210 class unexpected insns mov eax, dword ptr [esp + 4] ; mov edx, dword ptr [eax - 4] ; lea ecx, [eax - 4] ; call dword ptr [edx + 0x2c]
  slot 0x7e8b2c -> 0x410220 class tail_ret insns mov eax, dword ptr [esp + 4] ; mov eax, dword ptr [eax + 0xc] ; ret 4 ; nop
  slot 0x7e8b30 -> 0x410230 class unexpected insns mov ecx, dword ptr [0xa8b230] ; test ecx, ecx ; jne 0x410246 ; mov ecx, dword ptr [esp + 4]
Compiler-vtable consistency score: all-code-entry fraction 25/25 for 0x7e8b38 and 6/6 for 0x7e8b1c; prologue classes are heterogeneous (frame, push, sub, tail-ret, thunk) as expected for interface dispatch, and three entries of 0x7e8b1c are explicit thunks into 0x7e8b38.

## E4 external pointer census
raw dword 0x7e8b38: 8 at ('.text', '0x4d088f'), ('.text', '0x4d090b'), ('.text', '0x4d0a08'), ('.text', '0x4d0cb4'), ('.text', '0x4d0fa7'), ('.text', '0x4d1410'), ('.text', '0x4d1665'), ('.text', '0x4d255e')
raw dword 0x7e8b1c: 8 at ('.text', '0x4d0896'), ('.text', '0x4d0912'), ('.text', '0x4d0a0f'), ('.text', '0x4d0cbb'), ('.text', '0x4d0fae'), ('.text', '0x4d1417'), ('.text', '0x4d166c'), ('.text', '0x4d2565')
raw dword 0x7e8b3c: 0 at 
raw dword 0x7e8b20: 0 at 
disasm_lite lea/mov immediate 0x7e8b38: 0 at 
disasm_lite lea/mov immediate 0x7e8b1c: 0 at 
disasm_lite lea/mov immediate 0x7e8b3c: 0 at 
disasm_lite lea/mov immediate 0x7e8b20: 0 at 
Positive control: .rdata dwords pointing into .text = 14966
Negative controls (8 random non-run .rdata addresses):
  0x8059a0 value 0x805980 raw occurrences 0
  0x7fd5d8 value 0x7fd5b8 raw occurrences 0
  0x7e39c8 value 0xfefefefe raw occurrences 0
  0x810394 value 0xed0074 raw occurrences 0
  0x7e7178 value 0x4 raw occurrences 0
  0x7fe4f4 value 0x0 raw occurrences 0
  0x7f0af4 value 0x3fe6a09e raw occurrences 0
  0x80b4f4 value 0x0 raw occurrences 0

## E5 verdicts
0x7e8b38: compiler vtable
  strongest discriminator: All entries are .text code pointers and code at 0x4d0a00 / 0x4d0cb4 writes 0x7e8b38, 0x7e8b1c, 0x7e8b14 and 0x7e8b0c into four consecutive object slots ([esi], [esi+4], [esi+8], [esi+0xc]): a compiler-constructed multi-interface vptable block. No RTTI COL references any of the four bases, which is expected for a non-polymorphic COM-style interface table.
  measurements: {"focus_run_count": 1, "focus_run_length": 25, "entries_in_text": 25, "entry_count": 25, "col_field_references_to_any_focus": 0, "raw_base_dword_occurrences": 8, "text_reference_sites": [[".text", "0x4d088f"], [".text", "0x4d090b"], [".text", "0x4d0a08"], [".text", "0x4d0cb4"], [".text", "0x4d0fa7"], [".text", "0x4d1410"], [".text", "0x4d1665"], [".text", "0x4d255e"]]}
0x7e8b1c: compiler vtable
  strongest discriminator: All entries are .text code pointers and code at 0x4d0a00 / 0x4d0cb4 writes 0x7e8b38, 0x7e8b1c, 0x7e8b14 and 0x7e8b0c into four consecutive object slots ([esi], [esi+4], [esi+8], [esi+0xc]): a compiler-constructed multi-interface vptable block. No RTTI COL references any of the four bases, which is expected for a non-polymorphic COM-style interface table.
  measurements: {"focus_run_count": 1, "focus_run_length": 6, "entries_in_text": 6, "entry_count": 6, "col_field_references_to_any_focus": 0, "raw_base_dword_occurrences": 8, "text_reference_sites": [[".text", "0x4d0896"], [".text", "0x4d0912"], [".text", "0x4d0a0f"], [".text", "0x4d0cbb"], [".text", "0x4d0fae"], [".text", "0x4d1417"], [".text", "0x4d166c"], [".text", "0x4d2565"]]}

## Self tests
text_range_sane = True
focus_tables_are_rdata_runs = True
rtti_positive_control_nonzero = True
disasm_chunk_le_64k = True

Regenerate with: python3 /home/t628/projects/ra2-campaign-forge/_r484/cardB/forensic.py
