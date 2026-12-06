# R483 Card A - S1 .rdata immediate validation (measured)

- file: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- size: 4825360 bytes
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- image_base: `0x400000`, size_of_image: `0x796000`

## Sections

| name | VA | RVA | raw | vsize | rsize | flags |
|---|---|---|---|---|---|---|
| .text | 0x401000 | 0x1000 | 0x1000 | 0x3df38d | 0x3e0000 | 0x60000020 |
| .rdata | 0x7e1000 | 0x3e1000 | 0x3e1000 | 0x30074 | 0x31000 | 0x40000040 |
| .data | 0x812000 | 0x412000 | 0x412000 | 0x367be4 | 0x6c000 | 0xc0000040 |
| .rsrc | 0xb7a000 | 0x77a000 | 0x47e000 | 0x18128 | 0x19000 | 0x40000040 |
| .detour | 0xb93000 | 0x793000 | 0x497000 | 0x2718 | 0x3000 | 0xc0000040 |

## Four VA anchors

| VA | section | file offset | 64B first dword | .text dwords | prologue hits |
|---|---|---|---|---|---|
| 0x7e8b38 | .rdata | 0x3e8b38 | 0x410260 | 16 | 4 |
| 0x7e8b1c | .rdata | 0x3e8b1c | 0x4105e0 | 15 | 3 |
| 0x7e8b14 | .rdata | 0x3e8b14 | 0x410580 | 14 | 1 |
| 0x7e8b0c | .rdata | 0x3e8b0c | 0x410590 | 13 | 0 |

Decoded .text candidates (exact anchor detail):

- 0x410260 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x410300 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x410310 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x4d27d0 detail=('mov', 'eax, dword ptr [esp + 8]') prologue=[] +1=inc +2=and
- 0x410450 detail=('mov', 'ecx, dword ptr [esp + 4]') prologue=[] +1=dec +2=and
- 0x4d2510 detail=('sub', 'esp, 0x14') prologue=['sub_esp_imm8'] +1=in +2=adc
- 0x4d24a0 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x4103e0 detail=('push', 'esi') prologue=['push_esi'] +1=mov +2=je
- 0x4d2910 detail=('push', 'esi') prologue=['push_esi'] +1=mov +2=int1
- 0x410470 detail=('ret', '') prologue=[] +1=nop +2=nop
- 0x410480 detail=('ret', '8') prologue=[] +1=or +2=add
- 0x4d27b0 detail=('mov', 'eax, 0x3d') prologue=[] +1=cmp +2=add
- 0x4d27c0 detail=('mov', 'eax, 0x78') prologue=[] +1=js +2=add
- 0x4d2810 detail=('push', 'esi') prologue=['push_esi'] +1=push +2=mov
- 0x410490 detail=('or', 'eax, 0xffffffff') prologue=[] +1=enter +2=inc
- 0x4104a0 detail=('xor', 'eax, eax') prologue=[] +1=rol +2=ret
- 0x4105e0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x4105f0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410600 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410210 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410220 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410230 detail=('mov', 'ecx, dword ptr [0xa8b230]') prologue=[] +1=or +2=xor
- 0x410260 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x410300 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x410310 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x4d27d0 detail=('mov', 'eax, dword ptr [esp + 8]') prologue=[] +1=inc +2=and
- 0x410450 detail=('mov', 'ecx, dword ptr [esp + 4]') prologue=[] +1=dec +2=and
- 0x4d2510 detail=('sub', 'esp, 0x14') prologue=['sub_esp_imm8'] +1=in +2=adc
- 0x4d24a0 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x4103e0 detail=('push', 'esi') prologue=['push_esi'] +1=mov +2=je
- 0x4d2910 detail=('push', 'esi') prologue=['push_esi'] +1=mov +2=int1
- 0x410580 detail=('xor', 'al, al') prologue=[] +1=rol +2=ret
- 0x4105e0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x4105f0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410600 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410210 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410220 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410230 detail=('mov', 'ecx, dword ptr [0xa8b230]') prologue=[] +1=or +2=xor
- 0x410260 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x410300 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x410310 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x4d27d0 detail=('mov', 'eax, dword ptr [esp + 8]') prologue=[] +1=inc +2=and
- 0x410450 detail=('mov', 'ecx, dword ptr [esp + 4]') prologue=[] +1=dec +2=and
- 0x4d2510 detail=('sub', 'esp, 0x14') prologue=['sub_esp_imm8'] +1=in +2=adc
- 0x4d24a0 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x410590 detail=('ret', '4') prologue=[] +1=add +2=add
- 0x410580 detail=('xor', 'al, al') prologue=[] +1=rol +2=ret
- 0x4105e0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x4105f0 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410600 detail=('sub', 'dword ptr [esp + 4], 4') prologue=[] +1=insb +2=and
- 0x410210 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410220 detail=('mov', 'eax, dword ptr [esp + 4]') prologue=[] +1=inc +2=and
- 0x410230 detail=('mov', 'ecx, dword ptr [0xa8b230]') prologue=[] +1=or +2=xor
- 0x410260 detail=('mov', 'eax, dword ptr [esp + 0xc]') prologue=[] +1=inc +2=and
- 0x410300 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x410310 detail=('mov', 'eax, 1') prologue=[] +1=add +2=add
- 0x4d27d0 detail=('mov', 'eax, dword ptr [esp + 8]') prologue=[] +1=inc +2=and
- 0x410450 detail=('mov', 'ecx, dword ptr [esp + 4]') prologue=[] +1=dec +2=and

## Data xrefs (whole-file 4-byte LE)

- 0x7e8b38 : 8 occurrence(s) ['0xd088f', '0xd090b', '0xd0a08', '0xd0cb4', '0xd0fa7', '0xd1410', '0xd1665', '0xd255e']
- 0x7e8b1c : 8 occurrence(s) ['0xd0896', '0xd0912', '0xd0a0f', '0xd0cbb', '0xd0fae', '0xd1417', '0xd166c', '0xd2565']
- 0x7e8b14 : 8 occurrence(s) ['0xd089d', '0xd0919', '0xd0a16', '0xd0cc2', '0xd0fb5', '0xd141e', '0xd1673', '0xd256c']
- 0x7e8b0c : 8 occurrence(s) ['0xd08a4', '0xd0920', '0xd0a1d', '0xd0cc9', '0xd0fbc', '0xd1425', '0xd167a', '0xd2573']

## E8/E9 inbound to candidate targets

- .text instructions scanned: 1150117
- E8/E9 rel32 instructions: 58058
- 0x410210 : inbound=0 sites=[]
- 0x410220 : inbound=14 sites=['0x413e89', '0x414174', '0x422a5f', '0x43bbd5', '0x43bfa7', '0x517bce', '0x517ec3', '0x71b846', '0x71bcf7', '0x71bec8', '0x735695', '0x7358e1', '0x74c902', '0x74cccb']
- 0x410230 : inbound=33 sites=['0x413dac', '0x41c91a', '0x42203d', '0x42774b', '0x43ba15', '0x45e2e8', '0x46643f', '0x46bd00', '0x47bd90', '0x4c52f4', '0x4f5e4e', '0x51158d', '0x517ae6', '0x523802', '0x5fc3b3', '0x5fe30b']
- 0x410260 : inbound=2 sites=['0x4105e5', '0x4142a2']
- 0x410300 : inbound=2 sites=['0x4105f5', '0x4142f5']
- 0x410310 : inbound=2 sites=['0x410605', '0x414305']
- 0x4103e0 : inbound=2 sites=['0x5f997a', '0x7220ac']
- 0x410450 : inbound=0 sites=[]
- 0x410470 : inbound=0 sites=[]
- 0x410480 : inbound=0 sites=[]
- 0x410490 : inbound=0 sites=[]
- 0x4104a0 : inbound=0 sites=[]
- 0x410580 : inbound=0 sites=[]
- 0x410590 : inbound=0 sites=[]
- 0x4105e0 : inbound=0 sites=[]
- 0x4105f0 : inbound=0 sites=[]
- 0x410600 : inbound=0 sites=[]
- 0x4d24a0 : inbound=0 sites=[]
- 0x4d2510 : inbound=0 sites=[]
- 0x4d27b0 : inbound=0 sites=[]
- 0x4d27c0 : inbound=0 sites=[]
- 0x4d27d0 : inbound=0 sites=[]
- 0x4d2810 : inbound=0 sites=[]
- 0x4d2910 : inbound=0 sites=[]

## .rdata dword-array scan

- aligned dwords: 50176
- consecutive .text-pointer runs length>=2: 1061
- max run length: 344
- four VA as table ENTRY: 0
- four VA as table BASE: 2
- base 0x7e8b1c length=6 first_text_targets=['0x4105e0', '0x4105f0', '0x410600', '0x410210', '0x410220', '0x410230']
- base 0x7e8b38 length=25 first_text_targets=['0x410260', '0x410300', '0x410310', '0x4d27d0', '0x410450', '0x4d2510', '0x4d24a0', '0x4103e0']

## Controls

- IAT slot VA count: 386
- .rdata dwords equal IAT slot VA: 0
- neg 0x7e8b38+1 value=0x7e8b39 count=0
- neg 0x7e8b38+2 value=0x7e8b3a count=0
- neg 0x7e8b38.lastbyte01 value=0x7e8b01 count=0
- neg 0x7e8b1c+1 value=0x7e8b1d count=0
- neg 0x7e8b1c+2 value=0x7e8b1e count=0
- neg 0x7e8b1c.lastbyte01 value=0x7e8b01 count=0
- neg 0x7e8b14+1 value=0x7e8b15 count=0
- neg 0x7e8b14+2 value=0x7e8b16 count=0
- neg 0x7e8b14.lastbyte01 value=0x7e8b01 count=0
- neg 0x7e8b0c+1 value=0x7e8b0d count=0
- neg 0x7e8b0c+2 value=0x7e8b0e count=0
- neg 0x7e8b0c.lastbyte01 value=0x7e8b01 count=0
- neg deadbeef value=0xdeadbeef count=0

## Assertions

- four_in_rdata = True
- all_negative_controls_zero = True
- wrong_anchor_dword_not_equal_plus1_plus2 = True
- data_xrefs_nonempty = True
- has_text_pointer_dwords = True
- has_prologue_text_pointer = True
- any_four_va_is_table_base = True
- any_four_va_is_table_entry = False

## Verdict

- function_pointer_table_vtable_like
