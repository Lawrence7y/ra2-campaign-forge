# S506-R506-B forensic summary

## Input and anchors

- exe: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360 bytes
- image base: 0x400000
- sections: .text 0x401000 4063232, .rdata 0x7e1000 200704, .data 0x812000 442368, .rsrc 0xb7a000 102400, .detour 0xb93000 12288
- 0x4af2eb bytes: 89542414 expected 89542414 match True
- 0x4af889 bytes: 895c2414 expected 895c2414 match True
- 0x4af2a0 entry first16: 8b44241883ec2085c056578bf98b4c24
- 0x4af800 entry first16: 8b44240c53568b742410578b7c241050

## E8 inbound scan

- lite instructions scanned: 1150311 over 0x401000 to 0x7e038d in 64KB chunks
- E8 sites targeting 0x4af2a0: 13
  - 0x46b248 bytes e853400400
  - 0x4b85eb bytes e8b06cffff
  - 0x4b8984 bytes e81769ffff
  - 0x4b89f5 bytes e8a668ffff
  - 0x4b8e1b bytes e88064ffff
  - 0x4b9832 bytes e8695affff
  - 0x4b998e bytes e80d59ffff
  - 0x707235 bytes e86680daff
  - 0x707432 bytes e8697edaff
  - 0x749d6e bytes e82d55d6ff
  - 0x749ee4 bytes e8b753d6ff
  - 0x7783d6 bytes e8c56ed3ff
  - 0x7b9516 bytes e8855dcfff
- E8 sites targeting 0x4aed70: 104
- distinct caller functions 0x4af2a0: 9
- distinct caller functions 0x4aed70: 59
- function-level overlap: 1

## 13 caller sites detail

function entry method: nearest preceding ret, then first prologue after it; if no prologue, skip int3/nop padding after ret. All entries are estimates, not linker symbols.

| call site | estimated func entry | ecx writes in last16 | edx writes in last16 | primary category |
| --- | --- | --- | --- | --- |
| 0x46b248 | 0x46b0c0 | ecx, dword ptr [esp + 0x118],ecx, dword ptr [esi],ecx, dword ptr [0x887314] | edx, [esp + 0x2c],edx, dword ptr [ecx + 0x30c] | stack_param |
| 0x4b85eb | 0x4b6c30 | ecx, [esp + 0x278],ecx, dword ptr [esp + 0x74],ecx, dword ptr [0x88730c] | edx, [esp + 0x19c],edx, dword ptr [esp + 0x58] | ebx_copy |
| 0x4b8984 | 0x4b6c30 | ecx, dword ptr [esi + 0x30],ecx, dword ptr [0x88730c] | edx, [esi + 0x20],edx, dword ptr [esp + 0x54] | stack_param |
| 0x4b89f5 | 0x4b6c30 | ecx, dword ptr [esi + 0x34],ecx, dword ptr [0x88730c] | edx, [esp + 0x1cc],edx, dword ptr [esp + 0x114] | stack_param |
| 0x4b8e1b | 0x4b6c30 | ecx, [esp + 0x250],ecx, dword ptr [0x88730c] | edx, [esp + 0x238],edx, dword ptr [esp + 0x74],edx, dword ptr [esp + 0x60] | ebx_copy |
| 0x4b9832 | 0x4b96a0 | ecx, [esp + 0x3c],ecx, dword ptr [0x88730c] | edx, [esp + 0x44],edx, dword ptr [esp + 0x80] | stack_param |
| 0x4b998e | 0x4b9890 | ecx, ebp,ecx, [esp + 0x54],ecx, dword ptr [0x88730c] | edx, [esp + 0x24],edx, ebp | ebx_copy |
| 0x707235 | 0x706ed4 | ecx, esi,ecx, [esp + 0x38],ecx, dword ptr [0x887314] | edx, [esp + 0x2c],edx, esi | stack_param |
| 0x707432 | 0x707280 | ecx, dword ptr [0x87f6c4],ecx, [esp + 0x38],ecx, dword ptr [0x887314] | edx, dword ptr [esp + 0x110],edx, dword ptr [0x87f6c4] | stack_param |
| 0x749d6e | 0x749b75 | ecx, dword ptr [0x87f6b4],ecx, [esp + 0x64],ecx, dword ptr [0x887314] | edx, dword ptr [esp + 0xd0],edx, dword ptr [0x87f6b4] | stack_param |
| 0x749ee4 | 0x749b75 | ecx, esi,ecx, [esp + 0x64],ecx, dword ptr [0x887314] | edx, dword ptr [esp + 0xd0],edx, esi | stack_param |
| 0x7783d6 | 0x778210 | ecx, [esp + 0x38],ecx, esi,ecx, edi | edx, [esp + 0x30],edx, ebx | ebx_copy |
| 0x7b9516 | 0x7b93f0 | ecx, [esp + 0x38],ecx, dword ptr [esp + 0x84] | edx, [esp + 0x5c],edx, dword ptr [0x87f6c8] | ebx_copy |

parameter category counts: {"ebx_copy": 5, "stack_param": 8}
parameter flag counts: {"constant": 1, "ebx_copy": 5, "push_sequence": 2, "stack_param": 13}

## Function bodies and definition chains

- 0x4af2a0 ret at 0x4af32d, body instructions 54, esp+0x14 writes 1
  - 0x4af2eb dword ptr [esp + 0x14], edx
- 0x4af800 ret at 0x4af8c0, body instructions 71, esp+0x14 writes 3
  - 0x4af843 dword ptr [esp + 0x14], 0
  - 0x4af86d dword ptr [esp + 0x14], 0
  - 0x4af889 dword ptr [esp + 0x14], ebx
- edx at 0x4af2eb defining insn: edx, dword ptr [ecx + 0xc] class memory_from_ecx
  - 0x4af2e8 memory_from_ecx
- ebx at 0x4af889 defining insn: ebx, dword ptr [esp + 0x10] class stack_or_frame_param
  - 0x4af87b stack_or_frame_param

## Overlap with 0x4aed70 callers

| func entry | 0x4af2a0 sites | 0x4aed70 sites | vtable writes | vtable loads |
| --- | --- | --- | --- | --- |
| 0x4b6c30 | 0x4b85eb,0x4b8984,0x4b89f5,0x4b8e1b | 0x4b7741,0x4b865f,0x4b8b5c,0x4b8d66,0x4b8f55 | 14 | 9 |
- 0x4b6c30 func 0x4b6dd0 writes 0x7e2104 at .rdata
- 0x4b6c30 func 0x4b6de2 writes 0x7e2070 at .rdata
- 0x4b6c30 func 0x4b704f writes 0x7e858c at .rdata
- 0x4b6c30 func 0x4b750e writes 0x7e856c at .rdata
- 0x4b6c30 func 0x4b7587 writes 0x7e854c at .rdata
- 0x4b6c30 func 0x4b75c4 writes 0x7e858c at .rdata
- 0x4b6c30 func 0x4b7a09 writes 0x7e2104 at .rdata
- 0x4b6c30 func 0x4b7a1b writes 0x7e2070 at .rdata

## Controls

- positive controls: {"e8_inbound_4aed70_nonzero": true, "e8_inbound_4af2a0_nonzero": true, "function_overlap_nonzero": true, "positive_control_count": 5, "prologue_candidates_nonzero": true, "stack_write_points_nonzero": true} count 5
- negative controls: {"deadbeef_literal_hits": 0, "negative_control_all_zero": true, "wrong_anchor_plus1_match_count": 0, "wrong_anchor_plus2_match_count": 0} all_zero True

## Verdict

- verdict: H4
- note: 静态证据不足以在单一解释上收敛，需要运行期别名与间接落点证据
- remaining evidence for win-main: 运行期对象别名：需要在 win-main 用 Win32/DirectDraw 注入采样确认 ebx/ecx/edx 是否指向同一实例; 间接调用落点：需要动态采样确认 0x4aed70 与 0x4af2a0 调用链中寄存器拼装的最终目标
