# R300 静态本体取证：堆描述符表生命周期状态与 0x7cf6ed 清理/0x7cf7e8 释放 walks

## 0 开局两问与区分判据

问题一：全局 0xb78b8c、0xb78b90 是否与 0xb78b98 的 16 描述符表属于同一生命周期状态；0x87c584 是否是描述符计数的阈值？判据：这三个全局的读/写是否出现在同一表生命周期函数集合（0x7cf6b1、0x7cf6ed、0x7cf762、0x7cf768、0x7cf77f、0x7cf7bd、0x7cf7e8）中，且 0x87c584 装入后是否参与针对描述符索引的 cmp/sub。

问题二：清理体 0x7cf6ed 与释放体 0x7cf7e8 是否共享 [base + idx*0x14] 描述符遍历惯用法？判据：两个函数体是否都以 0x14 为步长、读取 +0xc 句柄/+0x10 跨度字段，并以 HeapFree 或 HeapDestroy IAT 调用收尾。

本轮新增独立证据：两张执行卡分别给出三全局逐条引用表与两个函数体的 323 个 PE 逐字节核验地址；主会话另用小窗 capstone 独立复算 0x7cf70f 与 0x7cfa90 的精确指令序列，并对 0x7cfb12 的 ret 边界做 TSV 核验。不是对 R299 同一批记录换统计口径。

## 1 输入与哈希

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，四列 addr/bytes/mnemonic/operands
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- PE image base 0x400000
- 派发前 MAX_SUBAGENTS=4（MemAvailable 1624.9 MB），实际并发 2 张执行卡，未超上限；审计卡待执行卡回收后再派，受实时 MAX_SUBAGENTS=2 约束。

## 2 问题一：0xb78b8c/0xb78b90 是表生命周期游标，0x87c584 是独立索引上界

### 2.1 引用表（执行卡 A，30 地址 PE 零失配，主会话复算一致）

- 0xb78b8c：4 处。0x7cf7ac `mov [0xb78b8c], eax` 在 init 体 0x7cf77f（R299 已证 eax 为 0）；0x7cfaf8 `mov [0xb78b8c], ecx`、0x7cfb63 `mov eax,[0xb78b8c]`、0x7cfc08 `mov [0xb78b8c], ebx` 均在释放体 0x7cf7e8。写+读同属生命周期。
- 0xb78b90：21 处。0x7cf79c `and [0xb78b90],0` 在 init 体；0x7cfa14/0x7cfa47/0x7cfa56/0x7cfa6c/0x7cfa77/0x7cfa89/0x7cfa9c `mov eax,[0xb78b90]`、0x7cfae7 `cmp eax,[0xb78b90]`、0x7cfb03 `mov [0xb78b90],eax`、0x7cfdf5 `cmp ebx,[0xb78b90]`、0x7cfe08 `and [0xb78b90],0` 在 0x7cf7e8；另有 7 处于 0x7d02be 与 0x7d0387 清零。写+读同属生命周期。
- 0x87c584：5 处。0x7cf762 `mov eax,[0x87c584]` 后 `cmp eax,0x3f8` / `jbe` / `mov [0x87c584],eax`：这是带 0x3f8=1016 上界的独立 setter；0x7cf778 `mov [0x87c584],eax` 在 0x7cf768；三处 `cmp reg,[0x87c584]` 在 0x7c9473、0x7d0f9a、0x7d339b，分别 `ja` 走 0x7cfb13 分派。0x7cfb13 入口 `mov eax,[0xb78b94]`、`mov edx,[0xb78b98]` 确实读取描述符表计数与基址。

### 2.2 执行卡 A 判据与主会话复算

执行卡 A 最终交付 LIFECYCLE_STATE verdict SHARED_TABLE_STATE，逐条引用表给出 b8c_write+read_in_lifecycle=True、b90_write+read_in_lifecycle=True、c584_in_lifecycle=True、has_bound_cmp=True，30 地址 PE 零失配、5 项对照全过。主会话独立复算一致：0x7cfaf8/0x7cfb03 归到 0x7cf7e8（TSV 核实 0x7cfb12 为其 ret），故两个全局的写+读确在生命周期函数内。卡 A 在迭代中曾短暂输出 UNDETERMINED，最终产物已订正为 SHARED_TABLE_STATE，以最终 sha256 be17baaf... 版本为准。

结论：SHARED_TABLE_CURSOR_STATE 成立（0xb78b8c/0xb78b90 属表生命周期状态）；0x87c584 是独立的 0x3f8 上界索引，经 0x7cfb13 读取表计数/基址但与 0x10 描述符容量不等价，不能称作表容量阈值。H1 中针对两个全局与 0x87c584 界值数据流的主体成立；容量等价性不成立。

## 3 问题二：0x7cf6ed 与 0x7cf7e8 共享 0x14 描述符 walk

### 3.1 0x7cf6ed 全表清理循环（主会话小窗 capstone 独立复算）

原始字节 0x7cf700 起 64 字节：98008bb70056578b3d90127e008d700c68004000006800001000ff36ffd768008000006a00ff36ffd768008000006a00...（详见 result.txt）。精确指令：

- 0x7cf6f0 `cmp [0xb78b94], ebx`；0x7cf6fd `jle 0x7cf743`；0x7cf6ff `mov eax,[0xb78b98]`；0x7cf70c `lea esi,[eax+0xc]`
- 0x7cf70f `push 0x4000`；0x7cf714 `push 0x100000`；0x7cf719 `push [esi]`（+0xc 句柄）；0x7cf71b `call edi`（edi=[0x7e1290] VirtualFree）
- 0x7cf71d `push 0x8000`；0x7cf722 `push 0`；0x7cf724 `push [esi]`；0x7cf726 `call edi`（VirtualFree）
- 0x7cf728 `push [esi+4]`（+0x10 跨度）；0x7cf72d `push [0xb78b9c]`（堆句柄）；0x7cf733 `call ebp`（ebp=[0x7e127c] HeapFree）
- 0x7cf735 `add esi,0x14`；0x7cf738 `inc ebx`；0x7cf739 `cmp ebx,[0xb78b94]`；0x7cf73f `jl 0x7cf70f`；0x7cf743 `push [0xb78b98]` 进入 HeapDestroy 尾部

### 3.2 0x7cf7e8 单描述符释放尾部（主会话小窗 capstone 独立复算）

- 0x7cfa97 `push [eax+0xc]`；0x7cfa9a `call edi`（HeapFree）
- 0x7cfaa1 `push [eax+0x10]`；0x7cfaac `call [0x7e127c]`（HeapFree）
- 0x7cfabd `lea eax,[eax+eax*4]`；0x7cfac0 `shl eax,2`（count*0x14）；0x7cfac3 `mov ecx,eax`；0x7cfaca `sub ecx,[0xb78b90]`；0x7cfacc `lea ecx,[ecx+edx-0x14]`
- 0x7cfae1 `dec [0xb78b94]`；0x7cfae7 `cmp eax,[0xb78b90]`；0x7cfaef `sub eax,0x14`；0x7cfaf8 `mov [0xb78b8c],ecx`；0x7cfb03 `mov [0xb78b90],eax`；0x7cfb12 `ret`

IAT：0x7e1190=HeapDestroy、0x7e1278=HeapAlloc、0x7e127c=HeapFree、0x7e1290=VirtualFree、0x7e1298=HeapCreate。执行卡 B 的 323 地址 PE 零失配与主会话 67 个 result.txt 引用地址全映射一致。

结论：WALK_VERDICT SHARED_DESCRIPTOR_WALK 成立。0x7cf6ed 是全表清理（含 VirtualFree），0x7cf7e8 是单描述符释放并回写游标；二者共享 [base + idx*0x14]、+0xc/+0x10 字段和 HeapFree。差异点：仅 0x7cf6ed 到 HeapDestroy，0x7cf7e8 尾部用 HeapFree/VirtualFree。

## 4 控制与主会话复算

- 正控：0x7cf7ac `a38c8bb700`；0x7cf7a3 `8325948bb70000`；0x7cf7e8 入口 `55`；0x7cf6ed 入口 `53`；0x7cf70f `6800400000`；0x7cf735 `83c614`；0x7cfa97 `ff700c`；0x7cfabd `8d0480`；0x7cfac0 `c1e002`。
- 负控：伪 VA 0xdeadbeef 不可 PE 映射；伪 0x7cf7be 零直接 E8 调用者。
- 主会话脚本 _r300/lead/lead_recompute.py 独立复算 35/35 PASS、0 FAIL，输入 sha、TSV 行数、7 全局引用计数、7 函数调用者数、IAT 映射、正/负控全过；另对 0x7cf700/0x7cfa90 小窗 capstone 复算确认walks。
- 无 gamemd.exe 启动、无整段 detail=True、无孤儿取证进程。防 OOM：全程流式 TSV + 小窗 PE/capstone。

## 5 子代理用量

- 免费执行卡 #1513（R300-A，work/cn:hy4flash-free，申请 80 轮）：实跑 29 轮 / 806 秒，带 [OVERTIME]（13.43′ vs 预算 8′），交付 _r300/cardA_lifecycle/evidence.py、result.txt、SUMMARY_A.md，最终判词 LIFECYCLE_STATE verdict SHARED_TABLE_STATE，30 地址 PE 零失配。卡面在中途版本曾输出 UNDETERMINED，最终交付 sha256 be17baaf... 已订正。
- 免费执行卡 #1514（R300-B，work/cn:hy4flash-free，申请 80 轮）：实跑 24 轮 / 246 秒，无 OVERTIME，交付 _r300/cardB_walk/evidence.py、result.txt、SUMMARY_B.md，323 地址 PE 零失配，WALK_VERDICT SHARED_DESCRIPTOR_WALK；子代理自述曾据入口片段误判 SEPARATE_CLEANUP，检查完整 ret 边界后自行更正。
- 跨家族审计卡 #1515（R300-AUD，work/cn:deepseek-v4.1-flash，申请 50 轮）：实跑 51 轮 / 802 秒，带 [OVERTIME]（13.37′），harness 状态 failed / error_max_turns（超出 50 轮上限 1 轮）；但其在触顶前已交付完整 _r300/audit/AUDIT.md、recompute_v1_v8.py、recompute_out.txt，AUDIT_FINAL PASS，V1–V8 全 PASS 无 REFUTED，用 TSV 索引与原始字节扫描两条独立方法交叉验证。主会话另写 _r300/lead/audit_recompute.py 独立复算 63/63 PASS、0 FAIL，覆盖 V1–V8 全部数字与正负控；规则 D 复算成立，不采信未复算结论。
- 审计提出两条不改变判定的观察，主会话均已复算：`0x7cfb00` 是 `0x7cf7e8` 内第二汇聚点（`0x7cfa1b je` 与 `0x7cfa92 jne` 进入，`0x7cfafe jmp 0x7cfb03` 跳过），故 `0x7cfaf8` 仅在表项已释放分支执行；`0x7cf70c` 字节为 `8d700c`（非 `8d460c`）。容量自洽：0x10 × 0x14 = 0x140，与 0x7cf77f HeapAlloc 参数一致。
- 门禁/FACT_INDEX/不变量本轮未改；运行期对象身份留 win-main。
