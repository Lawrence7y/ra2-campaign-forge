# S482-R482-B evidence summary
- binary: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- size: 4825360
- ImageBase: `0x400000`
## Sections
| name | VA | VS | raw size | flags |
|---|---|---|---|---|
| .text | 0x401000 | 0x3df38d | 0x3e0000 | 0x60000020 |
| .rdata | 0x7e1000 | 0x30074 | 0x31000 | 0x40000040 |
| .data | 0x812000 | 0x367be4 | 0x6c000 | 0xc0000040 |
| .rsrc | 0xb7a000 | 0x18128 | 0x19000 | 0x40000040 |
| .detour | 0xb93000 | 0x2718 | 0x3000 | 0xc0000040 |

## Imports
- xyr.dll: IAT=12136776, names=0, thunks=1
- KERNEL32.dll: IAT=12136784, names=162, thunks=162
- USER32.dll: IAT=12137436, names=96, thunks=96
- GDI32.dll: IAT=12137824, names=22, thunks=22
- ADVAPI32.dll: IAT=12137916, names=9, thunks=9
- SHELL32.dll: IAT=12137956, names=1, thunks=1
- ole32.dll: IAT=12137964, names=15, thunks=15
- OLEAUT32.dll: IAT=12138028, names=11, thunks=11
- WINMM.dll: IAT=12138076, names=5, thunks=5
- WSOCK32.dll: IAT=12138100, names=19, thunks=19
- DDRAW.dll: IAT=12138180, names=1, thunks=1
- DSOUND.dll: IAT=12138188, names=0, thunks=1
- VERSION.dll: IAT=12138196, names=3, thunks=3
- COMCTL32.dll: IAT=12138212, names=6, thunks=7
- IMM32.dll: IAT=12138244, names=6, thunks=6
- binkw32.dll: IAT=12138272, names=13, thunks=13

IAT positive control: text_target_count=339 (usable)

## Site detail
- site 0x4d101a: call=[eax0x8] indirect=True prev5=5 next16=16 entry=0x4d0ef0 e8_inbound=1
- site 0x6ba83e: call=[edx0x5c] indirect=True prev5=5 next16=16 entry=None e8_inbound=0
- site 0x6ba87a: call=[edx0x5c] indirect=True prev5=5 next16=16 entry=None e8_inbound=0

## Text indirect call scan
- call_mem_total=18523
- top30 disp:
  - 0x0: 3638
  - 0xc: 1361
  - 0x8: 1310
  - 0x10: 1086
  - 0x2c: 859
  - 0x84: 819
  - 0x48: 765
  - 0x4: 541
  - 0x18: 329
  - 0x14: 238
  - 0x20: 232
  - 0x480: 231
  - 0x1b8: 226
  - 0x40: 223
  - 0x60: 211
  - 0x78: 210
  - 0x184: 205
  - 0x1e8: 204
  - 0x34: 188
  - 0x24: 181
  - 0x80: 170
  - 0x124: 161
  - 0x5c: 156
  - 0x7c: 142
  - 0xf8: 139
  - 0x88: 129
  - 0x44: 124
  - 0x74: 121
  - 0x3f8: 120
  - 0x1c8: 117

## Pointer scan
- rdata: aligned_positions=50176, candidates=4528, strict_rtti=0
- data: aligned_positions=110592, candidates=358, strict_rtti=0

## Controls and consistency
- negative controls: {"deadbeef": 0, "last_byte_01": 0, "wrong_anchor_plus1": 0, "wrong_anchor_plus2": 0}
- counts_match_arrays: True

## Verdict
- H2: All 3 sites use small disp (<=0x100); 4886 aligned .text-pointer positions found in .rdata/.data but strict RTTI (COL=0 + vftable[-1] TypeDescriptor) = 0; consistent with hand-written C-style function tables.

Recompute: `python3 /home/t628/projects/ra2-campaign-forge/_r482/cardB/forensic.py`
