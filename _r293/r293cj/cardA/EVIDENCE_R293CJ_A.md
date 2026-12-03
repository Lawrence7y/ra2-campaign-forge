=== R293CJ Card A : DynamicVectorClass<MultiplayerGameMode*>::slot2 @ 0x5d8730 ===
exe=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
image_base=0x400000  entry_file_offset=0x1d8730  section=.text
pos_file_offset=0x1d8900 section=.text ; neg_base=0x5d8930 neg_file_offset=0x1d8930 section=.text

--- A1 raw bytes / linear decode ---
bytes_read=0x100  first16=53558b6c240c5685ed578bf1747c8b5c  expected_prefix=53558b6c240c5685ed  match=True
function_insn_count=67  entry=0x5d8730  last_decoded=0x5d87d4
first_ret_address=0x5d87d4  ret_opcode=c20800  ret_mnemonic=ret  ret_opstr=8
linear_decode entry..ret:
  0x005d8730  53                   push     ebx
  0x005d8731  55                   push     ebp
  0x005d8732  8b6c240c             mov      ebp, dword ptr [esp + 0xc]
  0x005d8736  56                   push     esi
  0x005d8737  85ed                 test     ebp, ebp
  0x005d8739  57                   push     edi
  0x005d873a  8bf1                 mov      esi, ecx
  0x005d873c  747c                 je       0x5d87ba
  0x005d873e  8b5c2418             mov      ebx, dword ptr [esp + 0x18]
  0x005d8742  c6460c00             mov      byte ptr [esi + 0xc], 0
  0x005d8746  85db                 test     ebx, ebx
  0x005d8748  7514                 jne      0x5d875e
  0x005d874a  8d04ad00000000       lea      eax, [ebp*4]
  0x005d8751  50                   push     eax
  0x005d8752  e8c0061f00           call     0x7c8e17
  0x005d8757  83c404               add      esp, 4
  0x005d875a  8bf8                 mov      edi, eax
  0x005d875c  eb02                 jmp      0x5d8760
  0x005d875e  8bfb                 mov      edi, ebx
  0x005d8760  85ff                 test     edi, edi
  0x005d8762  c6460c01             mov      byte ptr [esi + 0xc], 1
  0x005d8766  746f                 je       0x5d87d7
  0x005d8768  8b4604               mov      eax, dword ptr [esi + 4]
  0x005d876b  85c0                 test     eax, eax
  0x005d876d  7439                 je       0x5d87a8
  0x005d876f  8b4e08               mov      ecx, dword ptr [esi + 8]
  0x005d8772  3be9                 cmp      ebp, ecx
  0x005d8774  7d02                 jge      0x5d8778
  0x005d8776  8bcd                 mov      ecx, ebp
  0x005d8778  33c0                 xor      eax, eax
  0x005d877a  85c9                 test     ecx, ecx
  0x005d877c  7e10                 jle      0x5d878e
  0x005d877e  8b5604               mov      edx, dword ptr [esi + 4]
  0x005d8781  40                   inc      eax
  0x005d8782  3bc1                 cmp      eax, ecx
  0x005d8784  8b5482fc             mov      edx, dword ptr [edx + eax*4 - 4]
  0x005d8788  895487fc             mov      dword ptr [edi + eax*4 - 4], edx
  0x005d878c  7cf0                 jl       0x5d877e
  0x005d878e  8a460d               mov      al, byte ptr [esi + 0xd]
  0x005d8791  84c0                 test     al, al
  0x005d8793  7413                 je       0x5d87a8
  0x005d8795  8b4604               mov      eax, dword ptr [esi + 4]
  0x005d8798  50                   push     eax
  0x005d8799  e89f031f00           call     0x7c8b3d
  0x005d879e  83c404               add      esp, 4
  0x005d87a1  c7460400000000       mov      dword ptr [esi + 4], 0
  0x005d87a8  33c0                 xor      eax, eax
  0x005d87aa  897e04               mov      dword ptr [esi + 4], edi
  0x005d87ad  85db                 test     ebx, ebx
  0x005d87af  0f94c0               sete     al
  0x005d87b2  896e08               mov      dword ptr [esi + 8], ebp
  0x005d87b5  88460d               mov      byte ptr [esi + 0xd], al
  0x005d87b8  eb07                 jmp      0x5d87c1
  0x005d87ba  8b16                 mov      edx, dword ptr [esi]
  0x005d87bc  8bce                 mov      ecx, esi
  0x005d87be  ff520c               call     dword ptr [edx + 0xc]
  0x005d87c1  8b4608               mov      eax, dword ptr [esi + 8]
  0x005d87c4  8b4e10               mov      ecx, dword ptr [esi + 0x10]
  0x005d87c7  3bc1                 cmp      eax, ecx
  0x005d87c9  7d03                 jge      0x5d87ce
  0x005d87cb  894610               mov      dword ptr [esi + 0x10], eax
  0x005d87ce  5f                   pop      edi
  0x005d87cf  5e                   pop      esi
  0x005d87d0  5d                   pop      ebp
  0x005d87d1  b001                 mov      al, 1
  0x005d87d3  5b                   pop      ebx
  0x005d87d4  c20800               ret      8

--- A2 distinct [esi+off] displacements ---
distinct_offsets=+0(0x0),+4(0x4),+8(0x8),+12(0xc),+13(0xd),+16(0x10)
  field +0 (0x0):
    0x005d87ba  8b16                 mov      edx, dword ptr [esi]                   read
  field +4 (0x4):
    0x005d8768  8b4604               mov      eax, dword ptr [esi + 4]               read
    0x005d877e  8b5604               mov      edx, dword ptr [esi + 4]               read
    0x005d8795  8b4604               mov      eax, dword ptr [esi + 4]               read
    0x005d87a1  c7460400000000       mov      dword ptr [esi + 4], 0                 write
    0x005d87aa  897e04               mov      dword ptr [esi + 4], edi               write
  field +8 (0x8):
    0x005d876f  8b4e08               mov      ecx, dword ptr [esi + 8]               read
    0x005d87b2  896e08               mov      dword ptr [esi + 8], ebp               write
    0x005d87c1  8b4608               mov      eax, dword ptr [esi + 8]               read
  field +12 (0xc):
    0x005d8742  c6460c00             mov      byte ptr [esi + 0xc], 0                write
    0x005d8762  c6460c01             mov      byte ptr [esi + 0xc], 1                write
  field +13 (0xd):
    0x005d878e  8a460d               mov      al, byte ptr [esi + 0xd]               read
    0x005d87b5  88460d               mov      byte ptr [esi + 0xd], al               write
  field +16 (0x10):
    0x005d87c4  8b4e10               mov      ecx, dword ptr [esi + 0x10]            read
    0x005d87cb  894610               mov      dword ptr [esi + 0x10], eax            write
  write_of_field_+4 : [('0x5d87a1', 'c7460400000000', 'mov', 'dword ptr [esi + 4], 0'), ('0x5d87aa', '897e04', 'mov', 'dword ptr [esi + 4], edi')]
  write_of_field_+8 : [('0x5d87b2', '896e08', 'mov', 'dword ptr [esi + 8], ebp')]
  write_of_field_+16 : [('0x5d87cb', '894610', 'mov', 'dword ptr [esi + 0x10], eax')]

--- A3 direct E8 calls in function ---
call_count=2
  0x005d8752  e8c0061f00  -> 0x7c8e17
  0x005d8799  e89f031f00  -> 0x7c8b3d
alloc_0x7c8e17_present=True  dealloc_0x7c8b3d_present=True

--- A4 element copy loop 0x5d876e..0x5d878c ---
  0x005d876f  8b4e08               mov      ecx, dword ptr [esi + 8]
  0x005d8772  3be9                 cmp      ebp, ecx
  0x005d8774  7d02                 jge      0x5d8778
  0x005d8776  8bcd                 mov      ecx, ebp
  0x005d8778  33c0                 xor      eax, eax
  0x005d877a  85c9                 test     ecx, ecx
  0x005d877c  7e10                 jle      0x5d878e
  0x005d877e  8b5604               mov      edx, dword ptr [esi + 4]
  0x005d8781  40                   inc      eax
  0x005d8782  3bc1                 cmp      eax, ecx
  0x005d8784  8b5482fc             mov      edx, dword ptr [edx + eax*4 - 4]
  0x005d8788  895487fc             mov      dword ptr [edi + eax*4 - 4], edx
  0x005d878c  7cf0                 jl       0x5d877e
scale4_present=True  src_load_present=True  dst_store_present=True
element_size_implied_by_scale_4 = 4 bytes (32-bit pointer); source field = old array pointer at [esi+4] held in edx
loop_decode=mov ecx, dword ptr [esi + 8] | cmp ebp, ecx | jge 0x5d8778 | mov ecx, ebp | xor eax, eax | test ecx, ecx | jle 0x5d878e | mov edx, dword ptr [esi + 4] | inc eax | cmp eax, ecx | mov edx, dword ptr [edx + eax*4 - 4] | mov dword ptr [edi + eax*4 - 4], edx | jl 0x5d877e

--- A5 controls ---
positive_control window 0x5d8900..0x5d8980 (0x80 bytes)
  0x005d8900  56                   push     esi
  0x005d8901  8bf1                 mov      esi, ecx
  0x005d8903  8b4604               mov      eax, dword ptr [esi + 4]
  0x005d8906  c70640ed7e00         mov      dword ptr [esi], 0x7eed40
  0x005d890c  85c0                 test     eax, eax
  0x005d890e  7417                 je       0x5d8927
  0x005d8910  8a4e0d               mov      cl, byte ptr [esi + 0xd]
  0x005d8913  84c9                 test     cl, cl
  0x005d8915  7410                 je       0x5d8927
  0x005d8917  50                   push     eax
  0x005d8918  e820021f00           call     0x7c8b3d
  0x005d891d  83c404               add      esp, 4
  0x005d8920  c7460400000000       mov      dword ptr [esi + 4], 0
  0x005d8927  8a442408             mov      al, byte ptr [esp + 8]
positive_control_vptr_imm_hits=[('0x5d8906', 'c70640ed7e00', 'mov', 'dword ptr [esi], 0x7eed40', True)]
positive_control_pass=True (vptr 0x7eed40 write at 0x5d8906)
negative_control synthetic_zero_window base=0x5d8930 len=0x80 decoded_insns=64 esi_field_accesses=0 e8_calls=0 pass=True

--- A6 full .text linear disasm_lite edge scan ---
section=.text va=0x401000 size=0x3e0000 chunk=0x10000
total_e8_call_edges=55424  total_e9_jmp_edges=2634
e8_call_edges_to_0x5d8730=0  e9_jmp_edges_to_0x5d8730=0

--- A7 hashes and verdict ---
sha256(gamemd.exe)=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256(out/reverse/symbols.json)=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
expected_offsets_present=True
H1_conditions: entry_bytes=True fields=True alloc=True dealloc=True loop=True ret=True
Q1 verdict: H1
Q1 answer: 0x5d8730 is DynamicVectorClass<MultiplayerGameMode*>::Set_Capacity (slot2/+8): allocation+relocation+deallocation with fields +4/+8/+0xc/+0xd/+0x10

=== SUMMARY JSON ===
{
  "Q1": "0x5d8730 is DynamicVectorClass<MultiplayerGameMode*>::Set_Capacity (slot2/+8), capacity/resize with allocate-relocate-deallocate; touches fields +4/+8/+0xc/+0xd/+0x10 plus a vptr read at +0 on the zero-count path",
  "verdict": "H1",
  "entry_bytes": {
    "va": "0x5d8730",
    "first16": "53558b6c240c5685ed578bf1747c8b5c",
    "expected": "53558b6c240c5685ed",
    "match": true,
    "bytes_read": 256,
    "ret_address": "0x5d87d4",
    "ret_opcode": "c20800",
    "insn_count": 67
  },
  "field_offsets": {
    "distinct": [
      0,
      4,
      8,
      12,
      13,
      16
    ],
    "expected_present": true,
    "accesses": [
      {
        "addr": 6129474,
        "raw": "c6460c00",
        "off": 12,
        "mnemonic": "mov",
        "operands": "byte ptr [esi + 0xc], 0",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129506,
        "raw": "c6460c01",
        "off": 12,
        "mnemonic": "mov",
        "operands": "byte ptr [esi + 0xc], 1",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129512,
        "raw": "8b4604",
        "off": 4,
        "mnemonic": "mov",
        "operands": "eax, dword ptr [esi + 4]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129519,
        "raw": "8b4e08",
        "off": 8,
        "mnemonic": "mov",
        "operands": "ecx, dword ptr [esi + 8]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129534,
        "raw": "8b5604",
        "off": 4,
        "mnemonic": "mov",
        "operands": "edx, dword ptr [esi + 4]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129550,
        "raw": "8a460d",
        "off": 13,
        "mnemonic": "mov",
        "operands": "al, byte ptr [esi + 0xd]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129557,
        "raw": "8b4604",
        "off": 4,
        "mnemonic": "mov",
        "operands": "eax, dword ptr [esi + 4]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129569,
        "raw": "c7460400000000",
        "off": 4,
        "mnemonic": "mov",
        "operands": "dword ptr [esi + 4], 0",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129578,
        "raw": "897e04",
        "off": 4,
        "mnemonic": "mov",
        "operands": "dword ptr [esi + 4], edi",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129586,
        "raw": "896e08",
        "off": 8,
        "mnemonic": "mov",
        "operands": "dword ptr [esi + 8], ebp",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129589,
        "raw": "88460d",
        "off": 13,
        "mnemonic": "mov",
        "operands": "byte ptr [esi + 0xd], al",
        "access": "write",
        "operand_index": 0
      },
      {
        "addr": 6129594,
        "raw": "8b16",
        "off": 0,
        "mnemonic": "mov",
        "operands": "edx, dword ptr [esi]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129601,
        "raw": "8b4608",
        "off": 8,
        "mnemonic": "mov",
        "operands": "eax, dword ptr [esi + 8]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129604,
        "raw": "8b4e10",
        "off": 16,
        "mnemonic": "mov",
        "operands": "ecx, dword ptr [esi + 0x10]",
        "access": "read",
        "operand_index": 1
      },
      {
        "addr": 6129611,
        "raw": "894610",
        "off": 16,
        "mnemonic": "mov",
        "operands": "dword ptr [esi + 0x10], eax",
        "access": "write",
        "operand_index": 0
      }
    ],
    "key_writes": {
      "4": [
        [
          "0x5d87a1",
          "c7460400000000",
          "mov",
          "dword ptr [esi + 4], 0"
        ],
        [
          "0x5d87aa",
          "897e04",
          "mov",
          "dword ptr [esi + 4], edi"
        ]
      ],
      "8": [
        [
          "0x5d87b2",
          "896e08",
          "mov",
          "dword ptr [esi + 8], ebp"
        ]
      ],
      "16": [
        [
          "0x5d87cb",
          "894610",
          "mov",
          "dword ptr [esi + 0x10], eax"
        ]
      ]
    }
  },
  "direct_calls": [
    {
      "addr": 6129490,
      "raw": "e8c0061f00",
      "target": 8162839
    },
    {
      "addr": 6129561,
      "raw": "e89f031f00",
      "target": 8162109
    }
  ],
  "e8_edges_to_8730": 0,
  "e9_edges_to_8730": 0,
  "e8_edges_total": 55424,
  "e9_edges_total": 2634,
  "element_copy_loop": {
    "range": [
      "0x5d876e",
      "0x5d878c"
    ],
    "scale4": true,
    "src_load": true,
    "dst_store": true,
    "element_size_bytes": 4,
    "source_field": "+4 old array pointer",
    "decode": "mov ecx, dword ptr [esi + 8] | cmp ebp, ecx | jge 0x5d8778 | mov ecx, ebp | xor eax, eax | test ecx, ecx | jle 0x5d878e | mov edx, dword ptr [esi + 4] | inc eax | cmp eax, ecx | mov edx, dword ptr [edx + eax*4 - 4] | mov dword ptr [edi + eax*4 - 4], edx | jl 0x5d877e"
  },
  "controls_pass": true,
  "controls": {
    "positive": {
      "pass": true,
      "site": "0x5d8906",
      "vptr": "0x7eed40",
      "hits": [
        [
          6129926,
          "c70640ed7e00",
          "mov",
          "dword ptr [esi], 0x7eed40",
          true
        ]
      ]
    },
    "negative": {
      "pass": true,
      "base": "0x5d8930",
      "esi_accesses": 0,
      "e8_calls": 0
    }
  },
  "sha256": {
    "gamemd.exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "out/reverse/symbols.json": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
  }
}
