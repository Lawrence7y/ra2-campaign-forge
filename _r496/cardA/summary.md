# S496-R496-A · 0x8b3d10 全局槽写入者与 0x7e8bc0 第二 vtable 族关系
静态可复算取证：未启动 `gamemd.exe`、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`（62 块，去重 1394329 地址，直接 call 68247 条），`detail=True` 仅用于命中指令、其 ±32B 上下文和写入函数体。所有数字由单次运行的 `forensic.py` 产出。

## Work item 1 — PE 身份与基线锚点
字段 | 值
--- | ---
sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
size | 4825360
imagebase | 0x400000
entry_rva | 0x3cd80f
slot | 0x8b3d10 (section=.data, rva=0x4b3d10, in_section=0xa1d10, has_file_initial_value=False)
节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics
--- | --- | --- | --- | --- | --- | ---
.text | 0x401000 | 0x1000 | 0x1000 | 0x3e0000 | 0x3df38d | 0x60000020
.rdata | 0x7e1000 | 0x3e1000 | 0x3e1000 | 0x31000 | 0x30074 | 0x40000040
.data | 0x812000 | 0x412000 | 0x412000 | 0x6c000 | 0x367be4 | 0xc0000040
.rsrc | 0xb7a000 | 0x77a000 | 0x47e000 | 0x19000 | 0x18128 | 0x40000040
.detour | 0xb93000 | 0x793000 | 0x497000 | 0x3000 | 0x2718 | 0xc0000040

8 站点核验 8/8：0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c。字节错锚 +1=0、+2=0、deadbeef=0；另测错误字面 0x7e8b39=0, 0x7e8b3a=0, 0x7e8b1d=0, 0x7e8b1e=0, 0xdeadbeef=0 均为 0。

## Work item 2 — 全文件 `10 3d 8b 00` 扫描与逐命中 detail 解码
全文件命中 15 处；其中落在可执行 .text 的命中 15 处（写入 2、读取 5）。

file_offset | VA | RVA | section | local16 | in_text
--- | --- | --- | --- | --- | ---
0xd076f | 0x4d076f | 0xd076f | .text | `8b 00 c7 05 10 3d 8b 00 f4 44 7e 00` | True
0xd07a0 | 0x4d07a0 | 0xd07a0 | .text | `8a d1 c7 05 10 3d 8b 00 14 45 7e 00` | True
0xd094a | 0x4d094a | 0xd094a | .text | `7e 2d 50 a1 10 3d 8b 00 03 d1 b9 10` | True
0xd0951 | 0x4d0951 | 0xd0951 | .text | `00 03 d1 b9 10 3d 8b 00 52 ff 50 08` | True
0xd0b61 | 0x4d0b61 | 0xd0b61 | .text | `7e 2f 8b 15 10 3d 8b 00 03 c1 6a 00` | True
0xd0b6b | 0x4d0b6b | 0xd0b6b | .text | `6a 00 50 b9 10 3d 8b 00 ff 52 08 84` | True
0xd0d9d | 0x4d0d9d | 0xd0d9d | .text | `7e 2f 8b 15 10 3d 8b 00 03 c8 6a 00` | True
0xd0da7 | 0x4d0da7 | 0xd0da7 | .text | `6a 00 51 b9 10 3d 8b 00 ff 52 08 84` | True
0xd100e | 0x4d100e | 0xd100e | .text | `2e 03 c8 a1 10 3d 8b 00 6a 00 51 b9` | True
0xd1016 | 0x4d1016 | 0xd1016 | .text | `6a 00 51 b9 10 3d 8b 00 ff 50 08 84` | True
0xd149d | 0x4d149d | 0xd149d | .text | `7e 2f 8b 15 10 3d 8b 00 03 c8 6a 00` | True
0xd14a7 | 0x4d14a7 | 0xd14a7 | .text | `6a 00 51 b9 10 3d 8b 00 ff 52 08 84` | True
0xd165f | 0x4d165f | 0xd165f | .text | `24 10 50 b9 10 3d 8b 00 c7 07 38 8b` | True
0xd1680 | 0x4d1680 | 0xd1680 | .text | `7e 00 8b 15 10 3d 8b 00 89 7c 24 14` | True
0x27e215 | 0x67e215 | 0x27e215 | .text | `c4 08 c3 ba 10 3d 8b 00 8b ce e8 50` | True

literal_va | instruction_va | instruction_start? | offset_in_insn | bytes | text | access | source | full_pattern_in_one_insn | local_check
--- | --- | --- | ---: | --- | --- | --- | --- | --- | ---
0x4d076f | 0x4d076d | False | 2 | `c7 05 10 3d 8b 00 f4 44 7e 00` | `mov dword ptr [0x8b3d10], 0x7e44f4` | write | 0x7e44f4 | True | True
0x4d07a0 | 0x4d079e | False | 2 | `c7 05 10 3d 8b 00 14 45 7e 00` | `mov dword ptr [0x8b3d10], 0x7e4514` | write | 0x7e4514 | True | True
0x4d094a | 0x4d0949 | False | 1 | `a1 10 3d 8b 00` | `mov eax, dword ptr [0x8b3d10]` | read | dword ptr [0x8b3d10] | True | True
0x4d0951 | 0x4d0950 | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d0b61 | 0x4d0b5f | False | 2 | `8b 15 10 3d 8b 00` | `mov edx, dword ptr [0x8b3d10]` | read | dword ptr [0x8b3d10] | True | True
0x4d0b6b | 0x4d0b6a | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d0d9d | 0x4d0d9b | False | 2 | `8b 15 10 3d 8b 00` | `mov edx, dword ptr [0x8b3d10]` | read | dword ptr [0x8b3d10] | True | True
0x4d0da7 | 0x4d0da6 | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d100e | 0x4d100c | False | 2 | `c8 a1 10 3d` | `enter 0x10a1, 0x3d` | unclassified | 0x3d | False | False
0x4d1016 | 0x4d1015 | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d149d | 0x4d149b | False | 2 | `8b 15 10 3d 8b 00` | `mov edx, dword ptr [0x8b3d10]` | read | dword ptr [0x8b3d10] | True | True
0x4d14a7 | 0x4d14a6 | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d165f | 0x4d165e | False | 1 | `b9 10 3d 8b 00` | `mov ecx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True
0x4d1680 | 0x4d167e | False | 2 | `8b 15 10 3d 8b 00` | `mov edx, dword ptr [0x8b3d10]` | read | dword ptr [0x8b3d10] | True | True
0x67e215 | 0x67e214 | False | 1 | `ba 10 3d 8b 00` | `mov edx, 0x8b3d10` | imm_only | 0x8b3d10 | True | True

每个 .text 命中均有前后 32 字节上下文、覆盖指令的 detail 操作数（imm/disp/regs_read/regs_write）；14 处完整模式落在单条指令的 imm32/disp32 内并通过独立起解码核验，`0x4d100e` 一处模式横跨 `enter` 尾字节与相邻指令，属伪命中（full_pattern_in_one_insn=False）。逐条见 `evidence.json` 的 `work2_pattern_scan.text_hits`。

## Work item 3 — 写入函数体边界、静态边与 E8 入站
write_literal_va | write_insn | prev_ret | after_ret | aligned16 | chosen_start | body_len | first_ret | calls | helper_edge | vtable_const_refs | e8_inbound | src8_tail
--- | --- | --- | --- | --- | --- | ---: | --- | ---: | --- | --- | ---: | --- | ---
0x4d076f | 0x4d076d | 0x4d0749 | 0x4d074a | 0x4d0761 | 0x4d0761 | 44 | 0x4d078c | 0x7c978a | False | 0 | 0 | `mov byte ptr [0x8b3d1c], 1 / mov byte ptr [0x8b3d1d], al / mov dword ptr [0x8b3d10], 0x7e44f4`
0x4d07a0 | 0x4d079e | 0x4d078c | 0x4d078d | None | 0x4d078d | 91 | 0x4d07e7 | 0x7c8b3d | False | 0 | 0 | `jne 0x4d07e7 / mov dl, cl / mov dword ptr [0x8b3d10], 0x7e4514`

写入函数 E8 入站：0x4d0761=0, 0x4d078d=0。
与安装器同址/同函数：[]；调用 0x4d2db0 的写入点：[]；写入函数中引用 0x7e8b38/0x7e8b1c/0x7e8bc0：[]；前 8 条中出现这些常量/helper：[]。

## Work item 4 — 字节锚、正反控
- 0x4d0956 字节 `ff 50 08`（应 `ff 50 08`，ok=True）。
- 安装写 `c7 47 5c c0 8b 7e 00`：0x4d1855 处 `c7 47 5c c0 8b 7e 00`（ok=True），.text 中共 1 处：0x4d1855。
- 0x4d2d16 处 `c7 06 c0 8b 7e 00`（应 `c7 06 c0 8b 7e 00`，ok=True）。
- 正控：6/6 非零（要求≥5）：0x410170=48, 0x4101c0=44, 0x410320=54, 0x410380=42, 0x565730=435, 0x6d2790=58。
- 负控 E8 入站：+1=0、+2=0、deadbeef=0（均须 0）；0x4d2db0 helper E8 入站=5（字节核验 5/5）；0x7e8bc0 E8 入站=0。
- capstone lite 与 raw E8 rel32 双算法逐目标一致：True（16 目标）。

## 判定与仍缺证据
- H1（同族：写点与 0x7e8bc0 安装器同函数/直接 E8/共享数据源）：False。实测同函数=[]、call helper=[]、常量引用=[]、来源回溯=[]。
- H2（异族：写点独立且无上述静态边）：True（写入点=2）。
- H3（静态不足，恒为残余）：True。
- verdict: `H2_DISTINCT_FAMILY_WITH_H3_RESIDUAL`。

- 仍缺证据：
  - No dynamic object identity / this-pointer provenance for the object at [eax+8] in 0x4d0956; family membership stays structural.
  - Runtime-filled .data slots, virtual dispatch tables, exception targets and register-indirect calls cannot be excluded statically.
  - Function starts use prior-ret + 16-byte-alignment heuristics, not a CFG; strict prologue heuristics were falsified in R492.
  - Source-register provenance is limited to the 8 statically decoded instructions preceding each write; heap/stack aliasing is unresolved.

## 自检
self-tests: 23/23 pass

- [PASS] sha256_matches_R495: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- [PASS] size_matches_R495: 4825360
- [PASS] imagebase_is_0x400000: 0x400000
- [PASS] eight_baseline_sites_verified: 8/8
- [PASS] site_shift_plus1_zero: 0
- [PASS] site_shift_plus2_zero: 0
- [PASS] site_deadbeef_zero: 0
- [PASS] slot_has_no_file_initial_value: {'va': '0x8b3d10', 'rva': '0x4b3d10', 'section': '.data', 'delta_in_section': '0xa1d10', 'section_raw_size': 442368, 'has_file_initial_value': False, 'pattern': '10 3d 8b 00'}
- [PASS] full_file_pattern_hits_nonzero: 15
- [PASS] all_text_hits_covered_by_instruction: 15/15
- [PASS] all_text_hits_local_crosschecked: 14/14 full-pattern hits
- [PASS] all_writer_bodies_bounded: [44, 91]
- [PASS] lite_vs_raw_e8_identical: targets=16
- [PASS] helper_e8_bytes_ok: 5/5
- [PASS] positive_control_5plus_nonzero: 6/6
- [PASS] wrong_anchor_plus1_e8_zero: 0
- [PASS] wrong_anchor_plus2_e8_zero: 0
- [PASS] wrong_anchor_deadbeef_e8_zero: 0
- [PASS] call_indirect_bytes_ff5008: ff 50 08
- [PASS] install_write_c7475cc08b7e00_present: 1@text, at1855=True
- [PASS] install_write_at_0x4d2d16_present: c7 06 c0 8b 7e 00
- [PASS] detail_scope_limited: ok
- [PASS] full_scan_nonempty: addrs=1394329 calls=68247
