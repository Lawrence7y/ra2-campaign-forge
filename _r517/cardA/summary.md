# S517-R517-A 取证结论

## 元信息

- EXE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 文件大小: 4825360 字节; ImageBase: 0x400000
- .text 起始 VA: 0x401000; 大小: 4060045; 分块 65536 字节, 共 176 块; 线性指令 1392527 条; call 指令 94786 条
- 全段用 disasm_lite 且 detail=False; detail=True 仅用于 8 个有界函数体与写点窗口

## 锚点核验

- 0x887314 静止字节期望 8c000e000f050000, 实测 8c000e000f050000, 命中=True
- 0x6d456c 写指令字节期望 a314738800, 8 处写点全部命中=True
- 错锚: target+1 命中=0, target+2 命中=0, deadbeef 计数=0 (均为 0 通过)

## 八处写点与前驱调用

- 写 0x6d456c (命中=True): 前驱 call 0x6d455e 类型=indirect 目标=[edx + 0x60] 距离=14
  函数体 entry=不可判 字节=不可判 指令=不可判 ret=不可判 this字段写=不可判 全局槽写=不可判 调用站点=0 分类=indirect_undecidable
- 写 0x4b7696 (命中=True): 前驱 call 0x4b7688 类型=indirect 目标=[edx + 0x10] 距离=14
  函数体 entry=不可判 字节=不可判 指令=不可判 ret=不可判 this字段写=不可判 全局槽写=不可判 调用站点=0 分类=indirect_undecidable
- 写 0x4c3e42 (命中=True): 前驱 call 0x4c3e25 类型=indirect 目标=dword ptr [edx + 8] 距离=29
  函数体 entry=不可判 字节=不可判 指令=不可判 ret=不可判 this字段写=不可判 全局槽写=不可判 调用站点=0 分类=indirect_undecidable
- 写 0x4f4492 (命中=True): 前驱 call 0x4f4467 类型=indirect 目标=[edx + 0x24] 距离=43
  函数体 entry=不可判 字节=不可判 指令=不可判 ret=不可判 this字段写=不可判 全局槽写=不可判 调用站点=0 分类=indirect_undecidable
- 写 0x52c6ce (命中=True): 前驱 call 0x52c6a7 类型=rel32 目标=0x4068e0 距离=39
  函数体 entry=0x4068e0 字节=1 指令=1 ret=True this字段写=0 全局槽写=0 调用站点=1672 分类=leaf_no_field_write
- 写 0x52eafb (命中=True): 前驱 call 0x52eaeb 类型=indirect 目标=[edx + 0x10] 距离=16
  函数体 entry=不可判 字节=不可判 指令=不可判 ret=不可判 this字段写=不可判 全局槽写=不可判 调用站点=0 分类=indirect_undecidable
- 写 0x56133e (命中=True): 前驱 call 0x561331 类型=rel32 目标=0x4068e0 距离=13
  函数体 entry=0x4068e0 字节=1 指令=1 ret=True this字段写=0 全局槽写=0 调用站点=1672 分类=leaf_no_field_write
- 写 0x6a70c5 (命中=True): 前驱 call 0x6a70ae 类型=rel32 目标=0x6a70e0 距离=23
  函数体 entry=0x6a70e0 字节=952 指令=252 ret=True this字段写=0 全局槽写=4 调用站点=2 分类=global_write

## FF15/FF25 间接调用

- 全段 FF15/FF25 形式 call 计数: 3832 (仅记录槽地址, 不猜测运行期目标)
- 0x401422 ff1508127e00 [0x7e1208]
- 0x401463 ff1500137e00 [0x7e1300]
- 0x407566 ff15f4117e00 [0x7e11f4]
- 0x407610 ff15f8117e00 [0x7e11f8]
- 0x40762c ff15fc117e00 [0x7e11fc]
- 0x407642 ff1500127e00 [0x7e1200]
- 0x40764f ff1504127e00 [0x7e1204]
- 0x407728 ff15ec117e00 [0x7e11ec]
- 0x407740 ff15ec117e00 [0x7e11ec]
- 0x40774d ff15f0117e00 [0x7e11f0]
- 0x4077c8 ff15dc117e00 [0x7e11dc]
- 0x4077d5 ff15e0117e00 [0x7e11e0]
- 0x407848 ff15e4117e00 [0x7e11e4]
- 0x407996 ff15e8117e00 [0x7e11e8]
- 0x4079ad ff15ec117e00 [0x7e11ec]
- 0x407b82 ff15e8117e00 [0x7e11e8]

## 分类守恒与假设判定表

- 分类计数: leaf_no_field_write=2, arithmetic_state=0, global_write=1, construct_alloc=0, indirect_undecidable=5
- 守恒到 8: True
- 假设计数: H1=1 H2=2 H3=1 H4=5; 综合=H3
- H1 对象注入: 成立
- H2 状态计算: 部分
- H3 混合: 成立
- H4 静态不可判: 保留

逐点判定:
- 0x6d456c: H4_static_undecidable (nearest call is indirect or target unmapped; runtime vtable needed (win-main))
- 0x4b7696: H4_static_undecidable (nearest call is indirect or target unmapped; runtime vtable needed (win-main))
- 0x4c3e42: H4_static_undecidable (nearest call is indirect or target unmapped; runtime vtable needed (win-main))
- 0x4f4492: H4_static_undecidable (nearest call is indirect or target unmapped; runtime vtable needed (win-main))
- 0x52c6ce: H2_state_computation (target body is leaf/arithmetic state with no this field write; eax flows to slot)
- 0x52eafb: H4_static_undecidable (nearest call is indirect or target unmapped; runtime vtable needed (win-main))
- 0x56133e: H2_state_computation (target body is leaf/arithmetic state with no this field write; eax flows to slot)
- 0x6a70c5: H1_object_injection (弱证据: 目标函数有 4 处全局槽写回, 但无 this 字段写且非构造/分配函数; 详见下方细化补充, 严格语义下应改判 global state 而非对象注入)

说明: 逐点 H1 由脚本按“有全局写回即兼容对象指针”的宽口径给出；下方细化补充按严格构造特征复核后，该点不构成真实构造证据。

## 正反控自测

- 正控非零项: 8 / {"anchor_target_nonzero": 1, "eight_write_sites": 8, "eight_writes_anchor_matched": 8, "nearest_calls_resolved": 8, "direct_targets_resolved": 3, "target_bodies_analyzed": 2, "category_counts_sum": 8, "call_site_counts_sum": 1674}, 通过=True
- 负控全零: True
- 分类守恒: True; 全部通过=True

## 静态结论与仍缺的动态证据

- 静态结论: H3
- 仍缺 win-main 动态证据: 对间接调用槽在运行期解析真实 vtable 目标; 验证目标函数返回 eax 是否为对象指针或纯状态值; 对 this 字段写入点做运行期对象身份确认

## 证据链细化补充（逐条反汇编实测，不改变上述分类计数）

### 三处真实调用目标与函数体语义

- 0x52c6a7 与 0x561331 的 E8 目标同为 0x4068e0。该函数体仅 1 字节 0xc3 (ret)，无 this 字段写入、无全局写回，是纯空操作叶子；全 .text 直接调用站点 1672 处，符合编译器对空钩子的高频调用。写入 0x887314 的 eax 在这两处其实分别由 call 后的 mov eax,ebp 与 mov eax,[0x88730c] 决定，并非该 call 的返回值。
- 0x6a70ae 的 E8 目标为 0x6a70e0。函数体 952 字节 252 条指令，有 ret，无 this 字段写入，但有 4 处对全局 0xb0b518 与 0xb0b519 的字节写回，并有 11 次内部调用，静态表现为全局状态设置函数，不是构造或分配函数；直接调用站点 2 处。0x6a70c5 处写入的 eax 来自 call 后的 mov eax,[esp+0x14] 栈参数。
- 故按严格的函数体语义，H1 的“构造或分配函数”证据在静态上并未成立；分类 global_write 不等同于对象构造。

### 五处 vtable 间接调用细化

- 0x6d455e call [edx+0x60]：ecx 取自 [0x887314]，edx 取自 [ecx]，是 0x887314 对象自身 vtable 的 +0x60 槽。此处 0x887314 是被读取的对象指针，写回值来自栈参数 [esp+0x20]，不能据此判定写回的是对象指针。
- 0x4b7688 call [edx+0x10]：ecx 取自 [0x887640]，edx 取自 [ecx]，与 0x887314 无直接指针关系；写回 eax 来自 [0x88730c]。
- 0x4c3e25 call [edx+8] 与 0x4f4467 call [edx+0x24]：前驱 call 之后先有 ret 与函数边界，写回 eax 分别来自 [0x887310] 与 [0x88731c]，call_return 归因不可靠。
- 0x52eaeb call [edx+0x10]：ecx 取自 [0x887640]，写回 eax 来自 [0x88730c]，与 0x4b7688 共用同一 vtable 槽偏移。

### 对候选解释的影响

- 严格静态证据更偏向 H2 与 H4 的组合：至少 4 处写回 eax 来自全局状态槽 [0x88730c]/[0x887310]/[0x88731c] 或栈参数，而不是构造函数的对象返回；另外 5 处因 vtable 间接调用只能保留运行期不可判。
- 8 处中未发现任何目标函数体对 this 指针字段写入，静态上不能确认 0x887314 接收对象注入，也不能收敛到具体 vtable 地址。
- 综合仍记为 H3，但 H1 仅由 global_write 弱支持；若以严格构造特征为准，结论应表述为 H2 与 H4 混合。建议 win-main 动态记录 0x887314 写入瞬间的 eax 来源与 [0x887314] 对象 vtable 前 16 槽，以最终区分 H1 与 H2。
