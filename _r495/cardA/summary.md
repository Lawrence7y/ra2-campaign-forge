# S495-R495-A · 0x7e8bc0 前 7 个 .text 目标函数族与第二 vtable 身份
静态可复算取证：未启动 `gamemd.exe`、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`，`detail=True` 仅用于 7 个目标函数体、0x4d2db0 helper 体和 4 个绝对引用上下文。摘要与 `evidence.json` 由脚本单次运行输出。
## Work item 1 — PE 身份与 8 个安装站点锚点
字段 | 值
--- | ---
sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
size | 4825360
imagebase | 0x400000
entry_rva | 0x3cd80f
节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics
--- | --- | --- | --- | --- | --- | ---
.text | 0x401000 | 0x1000 | 0x1000 | 0x3e0000 | 0x3df38d | 0x60000020
.rdata | 0x7e1000 | 0x3e1000 | 0x3e1000 | 0x31000 | 0x30074 | 0x40000040
.data | 0x812000 | 0x412000 | 0x412000 | 0x6c000 | 0x367be4 | 0xc0000040
.rsrc | 0xb7a000 | 0x77a000 | 0x47e000 | 0x19000 | 0x18128 | 0x40000040
.detour | 0xb93000 | 0x793000 | 0x497000 | 0x3000 | 0x2718 | 0xc0000040

8 站点全部核验通过（8/8）：0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c。负控 shift+1=0、shift+2=0、末字节01=0、deadbeef=0。
## Work item 2 — 0x7e8bc0 连续 16 个 dword
slot | value | section | exec | in_text
--- | --- | --- | --- | ---
0x7e8bc0 | 0x4d2d10 | .text | True | True
0x7e8bc4 | 0x4d29b0 | .text | True | True
0x7e8bc8 | 0x4d2a10 | .text | True | True
0x7e8bcc | 0x4d2b20 | .text | True | True
0x7e8bd0 | 0x4d2b50 | .text | True | True
0x7e8bd4 | 0x4d2ba0 | .text | True | True
0x7e8bd8 | 0x4d2980 | .text | True | True
0x7e8bdc | 0x0 | UNMAPPED | False | False
0x7e8be0 | 0x0 | UNMAPPED | False | False
0x7e8be4 | 0x404e0000 | UNMAPPED | False | False
0x7e8be8 | 0xa2529d39 | UNMAPPED | False | False
0x7e8bec | 0x3f91df46 | UNMAPPED | False | False
0x7e8bf0 | 0x0 | UNMAPPED | False | False
0x7e8bf4 | 0x0 | UNMAPPED | False | False
0x7e8bf8 | 0x0 | UNMAPPED | False | False
0x7e8bfc | 0x5 | UNMAPPED | False | False

前 7 个均为可执行 .text，后 9 个为非执行数据（R494 基线一致）。
## Work item 3 — 全 .text E8 入站与双算法交叉核验
- 分块=62、去重地址=1394329、直接 call 总数=68247。
- 7 目标 E8 入站：0x4d2d10=0, 0x4d29b0=0, 0x4d2a10=0, 0x4d2b20=0, 0x4d2b50=0, 0x4d2ba0=0, 0x4d2980=0。0x4d2db0 helper E8 入站=5（0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547），E8 字节核验 ok=5 bad=0。
- 0x7e8bc0 表地址 E8 入站=0。错锚 +1=0、+2=0、deadbeef=0（必须 0）。
- capstone lite 与 raw E8 rel32 两套算法逐目标一致：True（all_match=True）。
- 正控：6/6 非零（要求≥5）：0x410170=48, 0x4101c0=44, 0x410320=54, 0x410380=42, 0x565730=435, 0x6d2790=58。
## Work item 4 — 7 个目标逐函数 detail 到首 ret
target | instruction_count | first_ret | body_length | prologue4 | calls | jmps | mem_writes | const_refs
--- | ---: | --- | ---: | --- | ---: | ---: | ---: | ---: |
0x4d2d10 | 24 | 0x4d2d56 | 73 | `56 8b f1 8b` | 2 | 0 | 4 | 1
0x4d29b0 | 35 | 0x4d29f6 | 73 | `8b 44 24 04` | 0 | 0 | 0 | 0
0x4d2a10 | 57 | 0x4d2a8f | 130 | `53 55 8b 6c` | 1 | 2 | 10 | 0
0x4d2b20 | 18 | 0x4d2b46 | 39 | `53 56 8b f1` | 1 | 0 | 3 | 0
0x4d2b50 | 13 | 0x4d2b61 | 20 | `8a 41 0c 53` | 0 | 0 | 0 | 0
0x4d2ba0 | 5 | 0x4d2ba9 | 12 | `8a 41 0c 84` | 0 | 0 | 0 | 0
0x4d2980 | 14 | 0x4d29a6 | 41 | `8b 54 24 08` | 0 | 0 | 4 | 0

0x4d2db0 helper：prologue=`53 56 57 8b`、body_length=81、call=0、jmp=0、mem_write=10、首 ret=0x4d2dfe。
prologue 4 字节分组：{'56 8b f1 8b': ['0x4d2d10'], '8b 44 24 04': ['0x4d29b0'], '53 55 8b 6c': ['0x4d2a10'], '53 56 8b f1': ['0x4d2b20'], '8a 41 0c 53': ['0x4d2b50'], '8a 41 0c 84': ['0x4d2ba0'], '8b 54 24 08': ['0x4d2980']}；与 helper 同组的目标：[]。
逐函数指令、写 disp、call/jmp 明细见 `evidence.json` 的 `work4_function_bodies.functions`。
## Work item 5 — 0x7e8bc0 四处绝对 dword 引用上下文
literal_va（dword 起始） | instruction_va | first_instruction | is_mov_mem_imm_0x7e8bc0 | disp
--- | --- | --- | --- | ---
0x4d1858 | 0x4d1855 | `mov dword ptr [edi + 0x5c], 0x7e8bc0` | True | edi + 0x5c
0x4d2d18 | 0x4d2d16 | `mov dword ptr [esi], 0x7e8bc0` | True | esi
0x4d2d68 | 0x4d2d66 | `mov dword ptr [esi], 0x7e8bc0` | True | esi
0x4d2dcc | 0x4d2dca | `mov dword ptr [esi], 0x7e8bc0` | True | esi

四处 dword 字面起始地址均落在一条形如 `mov dword ptr [reg+disp], 0x7e8bc0` 的写指令 imm32 内部（instruction_va=literal_va-2/3），disp=edi + 0x5c, esi, esi, esi。
## 判定与仍缺证据
- H1（同族 helper）：False。判据：7 个目标均有 ret、≥4 个共享 0x4d2db0 prologue、存在 E8 入站或静态边。实测共享 prologue=0、E8 入站非零=False。
- H2（异族 vtable）：True。判据：7 个目标均有 ret、≤2 个共享 prologue、E8 入站全 0、至少 1 处 `[reg+disp],0x7e8bc0` 写。实测共享 prologue=0、E8 入站非零=False、直接写=4。
- H3（静态不足）：True。R492 已证严格 prologue 被已知入口证伪；运行期填充目标无法静态排除。
- verdict: `H2_HETEROGENEOUS_VTABLE_WITH_H3_RESIDUAL`。
- 仍缺证据：
  - No dynamic object identity / this-pointer provenance; vtable family membership is structural only.
  - Runtime-filled jump tables, function pointers or exception targets in .data cannot be excluded statically.
  - Prologue byte patterns are weak heuristics, not CFG-derived function boundaries (R492 falsified strict prologue).
  - Call targets through registers/memory inside the seven bodies cannot be resolved without execution.

## 自检
self-tests: 22/22 pass
- [PASS] sha256_matches_R493: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- [PASS] size_matches_R493: 4825360
- [PASS] imagebase_is_0x400000: 0x400000
- [PASS] eight_baseline_sites_verified: 8/8
- [PASS] site_shift_plus1_zero: 0
- [PASS] site_shift_plus2_zero: 0
- [PASS] site_last_byte_01_zero: 0
- [PASS] site_deadbeef_zero: 0
- [PASS] c0_table_16_dwords_read: 16
- [PASS] first_seven_text_targets: ['.text', '.text', '.text', '.text', '.text', '.text', '.text']
- [PASS] all_seven_functions_have_ret: [True, True, True, True, True, True, True]
- [PASS] all_seven_bodies_within_512: [73, 73, 130, 39, 20, 12, 41]
- [PASS] detail_only_individual_bodies: ok
- [PASS] full_scan_nonempty: calls=68247 addrs=1394329
- [PASS] lite_vs_raw_e8_identical: {'0x410170': {'lite': 48, 'raw': 48, 'match': True}, '0x4101c0': {'lite': 44, 'raw': 44, 'match': True}, '0x410320': {'lite': 54, 'raw': 54, 'match': True}, '0x410380': {'lite': 42, 'raw': 42, 'match': True}, '0x4d2980': {'lite': 0, 'raw': 0, 'match': True}, '0x4d29b0': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2a10': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2b20': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2b50': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2ba0': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2d10': {'lite': 0, 'raw': 0, 'match': True}, '0x4d2db0': {'lite': 5, 'raw': 5, 'match': True}, '0x565730': {'lite': 435, 'raw': 435, 'match': True}, '0x6d2790': {'lite': 58, 'raw': 58, 'match': True}, '0x7e8bc0': {'lite': 0, 'raw': 0, 'match': True}, '0x7e8bc1': {'lite': 0, 'raw': 0, 'match': True}, '0x7e8bc2': {'lite': 0, 'raw': 0, 'match': True}, '0xdeadbeef': {'lite': 0, 'raw': 0, 'match': True}}
- [PASS] helper_e8_opcode_ok: ok=5 bad=0
- [PASS] positive_control_5plus_nonzero: 6/6
- [PASS] wrong_anchor_plus1_zero: 0
- [PASS] wrong_anchor_plus2_zero: 0
- [PASS] wrong_anchor_deadbeef_zero: 0
- [PASS] four_abs_refs_decoded: 4
- [PASS] four_abs_refs_all_mov_mem_imm: 4
