# S513-R513-B 取证摘要

## 1. 语料与入口字节

- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360 B
- ImageBase: 0x400000
- 节表: .text VA=0x1000 VS=0x3df38d RAW=0x1000 SIZE=0x3e0000; .rdata VA=0x3e1000 VS=0x30074 RAW=0x3e1000 SIZE=0x31000; .data VA=0x412000 VS=0x367be4 RAW=0x412000 SIZE=0x6c000; .rsrc VA=0x77a000 VS=0x18128 RAW=0x47e000 SIZE=0x19000; .detour VA=0x793000 VS=0x2718 RAW=0x497000 SIZE=0x3000
- 锚点 default_path 0x6d407e file_off=0x2d407e bytes=8b9c240801000085c00f84b10a0000a0
- 锚点 ecx_load 0x6d4556 file_off=0x2d4556 bytes=8b0d147388008b11ff52608b4424208b
- 锚点 vcall 0x6d455e file_off=0x2d455e bytes=ff52608b4424208b9c2408010000a314
- 锚点 global_887314 0x887314 file_off=0x487314 bytes=8c000e000f0500006d00730063007400
- 锚点 entry_4f4480 0x4f4480 file_off=0xf4480 bytes=83ec08a11c738800558b2d1473880056
- 错锚与 deadbeef 负控见 raw_results.json（映射必须为 false）

## 2. 0x6d407e 默认路径边界与读写

- 首条 ret: 0x6d4b48；指令数 769；字节跨度 0xacb B
- 0x887 全局读写数: 12；esp 栈槽读写数: 0
  - 0x6d40f3 mov edx, dword ptr [0x887314] bytes=8b1514738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d40ff mov edx, dword ptr [0x8872fc] bytes=8b15fc728800 focus=[{"kind": "global", "va": "0x8872fc"}]
  - 0x6d4105 mov dword ptr [0x887314], edx bytes=891514738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d4110 mov ecx, dword ptr [0x8872fc] bytes=8b0dfc728800 focus=[{"kind": "global", "va": "0x8872fc"}]
  - 0x6d4556 mov ecx, dword ptr [0x887314] bytes=8b0d14738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d456c mov dword ptr [0x887314], eax bytes=a314738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d45bc mov ecx, dword ptr [0x887314] bytes=8b0d14738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d45c2 mov eax, dword ptr [0x8872fc] bytes=a1fc728800 focus=[{"kind": "global", "va": "0x8872fc"}]
  - 0x6d462c mov eax, dword ptr [0x887314] bytes=a114738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d4639 mov dword ptr [0x887314], ebx bytes=891d14738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d46aa mov ecx, dword ptr [0x887314] bytes=8b0d14738800 focus=[{"kind": "global", "va": "0x887314"}]
  - 0x6d4934 mov dword ptr [0x887314], ecx bytes=890d14738800 focus=[{"kind": "global", "va": "0x887314"}]
- 分支数 71，调用数 63；分支与调用见 raw_results.json step2.branches/calls
- 门控 0x6d3f6c/0x6d3f73/0x6d3f7c 在默认路径体外: True
- 互斥关系: 0x6d3f7c je 0x6d407e is a direct conditional branch; taken path enters default body, fallthrough continues six-mode dispatch; mutual exclusion holds for this instruction pair

## 3. 0x6d455e call [edx+0x60] 的 edx/ecx 来源

- 窗口内 edx 写入数: 1；ecx 写入数: 3
  - edx 来源 0x6d455c mov edx, dword ptr [ecx]
  - ecx 来源 0x6d4532 mov ecx, 5
  - ecx 来源 0x6d453c mov ecx, dword ptr [0xb0ce88]
  - ecx 来源 0x6d4556 mov ecx, dword ptr [0x887314]
- call 指令: {"addr": "0x6d455e", "mnemonic": "call", "op_str": "dword ptr [edx + 0x60]", "bytes": "ff5260", "operands": [{"kind": "mem", "text": "[edx+0x60]", "base": "edx", "index": null, "scale": 1, "disp": 96, "segment": null}]}
- 0x887314 静态首字解引用候选数: 0
- 限制: relative-to-runtime-register read; static file dereference impossible without register value

## 4. 0x4f4480 三层 E8 入站

- 一层 26 处: 0x4c7b0e, 0x53b66b, 0x55d84f, 0x55d8f2, 0x55dbbe, 0x55e271, 0x5f0ad2, 0x6485d5, 0x64926a, 0x649440, 0x649848, 0x6498e2, 0x64998a, 0x6499ef, 0x649a72, 0x649afa, 0x649b7d, 0x649c07, 0x683f9a, 0x685d9a, 0x6863b9, 0x68655d, 0x6def16, 0x6def87, 0x6e28bf, 0x6e2937
- 二层 22 处: 0x48c918, 0x48ce8a, 0x4ef3f6, 0x55d14a, 0x55d1d8, 0x55d236, 0x55d854, 0x55de9a, 0x5ef701, 0x608206, 0x60d407, 0x62314e, 0x623d72, 0x624271, 0x647954, 0x648067, 0x64c911, 0x64cc0a, 0x68568d, 0x685ddd, 0x6ded0a, 0x726605
- 三层 22 处: 0x48c918, 0x48ce8a, 0x4ef3f6, 0x55d14a, 0x55d1d8, 0x55d236, 0x55d854, 0x55de9a, 0x5ef701, 0x608206, 0x60d407, 0x62314e, 0x623d72, 0x624271, 0x647954, 0x648067, 0x64c911, 0x64cc0a, 0x68568d, 0x685ddd, 0x6ded0a, 0x726605
- 三层站点集合: [{"layer": 3, "caller": "0x64c911", "callee_entry": "0x4c6cb0"}, {"layer": 3, "caller": "0x64cc0a", "callee_entry": "0x4c6cb0"}, {"layer": 3, "caller": "0x4ef3f6", "callee_entry": "0x53b5fd"}, {"layer": 3, "caller": "0x48ce8a", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x608206", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x60d407", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x62314e", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x623d72", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x624271", "callee_entry": "0x55d360"}, {"layer": 3, "caller": "0x55d854", "callee_entry": "0x55e160"}, {"layer": 3, "caller": "0x55de9a", "callee_entry": "0x55e160"}, {"layer": 3, "caller": "0x5ef701", "callee_entry": "0x5f0690"}, {"layer": 3, "caller": "0x68568d", "callee_entry": "0x648350"}, {"layer": 3, "caller": "0x685ddd", "callee_entry": "0x648350"}, {"layer": 3, "caller": "0x647954", "callee_entry": "0x648710"}, {"layer": 3, "caller": "0x648067", "callee_entry": "0x648710"}, {"layer": 3, "caller": "0x48c918", "callee_entry": "0x683eb0"}, {"layer": 3, "caller": "0x55d14a", "callee_entry": "0x685670"}, {"layer": 3, "caller": "0x55d1d8", "callee_entry": "0x685dc0"}, {"layer": 3, "caller": "0x55d236", "callee_entry": "0x6863e0"}, {"layer": 3, "caller": "0x726605", "callee_entry": "0x6dd8b0"}, {"layer": 3, "caller": "0x6ded0a", "callee_entry": "0x6e2520"}]
- 三层站点 22；第三层所在函数的上层 E8 调用者 79；l3_total 101（与 R512 main_recompute 口径一致）
- 一/二/三层站点去重合计 E8: 70
- 错锚 +1/2 与 deadbeef 命中数: {"wrong_anchor_plus_1": 0, "wrong_anchor_plus_2": 0, "deadbeef": 0}

## 5. 正反控

- 正控: {"default_path_instruction_count": 769, "default_path_global_or_stack_rw_count": 12, "edx_source_instruction_count_in_window": 1, "e8_layer1_2_3_total": 70, "byte_anchor_mapped_count": 5}
- 正控非零项: 5/5，pass=True
- 负控: {"wrong_anchor_plus_1": 0, "wrong_anchor_plus_2": 0, "deadbeef_e8_hits": 0, "deadbeef_mapped": false}
- 负控 pass=True

## 6. 判定表

- H1_default_path_real_consumption: {"supported": true, "globals_rw": 12, "stack_rw": 0, "evidence": "default path detail body contains explicit global/stack operand instructions"}
- H2_edx_object_locatable: {"supported": false, "edx_written_in_window": true, "ecx_load_at_6d4556": true, "static_vtable_candidates": 0, "evidence": "edx source is runtime-register dependent; no static vtable proof"}
- H3_third_layer_traceable: {"supported": true, "layer2_count": 22, "layer3_count": 22, "layer3_sites": ["0x48c918", "0x48ce8a", "0x4ef3f6", "0x55d14a", "0x55d1d8", "0x55d236", "0x55d854", "0x55de9a", "0x5ef701", "0x608206", "0x60d407", "0x62314e", "0x623d72", "0x624271", "0x647954", "0x648067", "0x64c911", "0x64cc0a", "0x68568d", "0x685ddd", "0x6ded0a", "0x726605"]}
- H4_static_undetermined: {"supported": false, "note": "Even with E8 sites, function boundaries are lexical heuristics and edx depends on runtime registers; win-main dynamic evidence still required"}
- controls_pass: True

## 7. 仍缺 win-main 动态证据

- 运行期 0x887314 指向对象的真实 vtable 与 0x60 槽目标，需在 gamemd.exe 进程中读取。
- 22 个二层站点所在函数的完整边界依赖符号表或栈展开，当前为词法启发式。
- 六组模式分支实际取值与默认路径命中频率，需动态采样确认。

复现: python3 /home/t628/projects/ra2-campaign-forge/_r513/cardB/forensic.py
