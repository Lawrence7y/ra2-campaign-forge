# R298 静态本体证据 — 0x7c93e8 释放体与 0x7c8e17 调用面订正

## 0 开局问题与判据

承接 R297：0x7c8b3d 是四指令释放薄壳，调用 0x7c93e8；0x7c8e17 有 2832 个直接调用者但参数形态未分类。本轮两问：

1. 0x7c93e8 是游戏自有释放例程还是 CRT 通用包装？判据是 ret 界内体、单一指针参数、临界区编号 9、游戏堆表/全局堆句柄与 IAT HeapFree。
2. 0x7c8e17 的调用者是否共享能绑定到类族或 0x7c8d20 回调的模式？判据是精确 E8 调用者集合、16 指令前窗参数分类、回调 push 与 0x7c8e25 调用点的重叠。

全程只读 PE 与 _r281_lead/insn.tsv，未启动 gamemd.exe，未对整段 .text 开启 detail=True。

## 1 执行卡交付

- free 执行卡 #1505（20 轮 / 290 秒，无 OVERTIME）：_r298/cardA_free_body/evidence.py、result.txt、SUMMARY_A.md；FREE_BODY_VERDICT REAL_GAME_ALLOCATOR。
- free 执行卡 #1506（24 轮 / 227 秒，无 OVERTIME）：_r298/cardB_call_class/evidence.py、result.txt、SUMMARY_B.md；CALL_CLASS_VERDICT HETEROGENEOUS。
- deepseek 只读审计 #1507（44 轮 / 831 秒，带 OVERTIME 13.85 分钟）：_r298/audit/AUDIT.md、R298_AUD.py、R298_AUD.txt；AUDIT_FINAL PARTIAL，V5/V7/V8 REFUTED、其余 PASS 或 COMPATIBLE。所有审计结论均经主会话独立脚本复算。

## 2 主会话独立复算

一次性流式脚本 _r298/lead/lead_recompute.py：3062 个引用地址的 PE 逐字节回读零失配；覆盖 20 条释放体、9 条尾部分支、172 个释放调用点、2832 个分配调用点、四个 push 0x7c8d20 与两个 0x7c8e25 调用者。辅助脚本 followup_recompute.py 对 172 个释放调用的 281 条指令逐字节回读零失配。sha256：binary 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。

### 2.1 0x7c93e8 释放体

线性体 20 条、47 字节，唯一首 ret 在 0x7c9416：push esi；mov esi,[esp+8] 即入口 [esp+4] 唯一指针实参；test esi,esi；je 0x7c942e；push 9 后 call 0x7cd9f5 进入临界区；push esi 后 call 0x7cf7bd 查询游戏堆表 0xb78b94/0xb78b98；call 0x7cf7e8 释放块；push 9 后 call 0x7cda56 退出临界区；add esp,0xc；pop esi；ret。四个直接 E8 调用目标是 0x7cd9f5、0x7cf7bd、0x7cf7e8、0x7cda56；线性体内零间接调用。

第二出口 0x7c9417 至 0x7c942f 含 push dword [0xb78b9c] 游戏全局堆句柄和 call dword [0x7e127c]，经导入表解析为 KERNEL32.dll!HeapFree。全 TSV 对 0x7c93e8 的直接 E8 调用者 172 个唯一地址，stub 内部指令 0x7c8b41 在集合内；伪地址 0x7c93e9 零调用者。0x7c8b3d 原始字节 ff742404e8a208000059c3 逐字节一致。关键地址在 symbols.json 中均无扁平符号名。

### 2.2 0x7c8e17 调用面与订正

精确 E8 调用者 2832，伪地址 0x7c8e18 零；三个已知 setter 调用点 0x5d85b6/0x5d8704/0x5d8752 各一次。卡 B 的原始直方图（朴素 TSV 前 16 行窗口）：exact_immediate 1682、register_derived 1032、stack_parameter 33、global_memory 2、this_field 15、register_or_call 31、unknown 37、other 0；审计指出该窗口跨函数边界，主会话 audit_boundary_recompute.py 独立复算严格连续且在 ret/jmp 截止的窗口：1681、1039、22、2、9、26、53、0，合计 2832。136 个不同立即数（卡 B 朴素窗误报 137，多出 0x816280 属于 0x406cb7 后一个调用 0x5b3c20）；全局地址唯一 0xabed14 频次 2。结论采用严格窗口口径。

0x7c8e17 的 2832 个调用者中无一在 16 指令窗内 push 0x7c8d20；全 TSV push 0x7c8d20 四处 0x4013b1/0x4015c3/0x7348d2/0x734e89，call 0x7c8d20 527 处。0x7c8e25 仅两个直接调用者 0x4015d2/0x734e93，均 push 0x7c8d20，窗口内无 0x7c8e17 调用。审计复核 0x734ec9 的 0x7c8e17 属于下一函数，距 0x734e93 36 字节但在 ret 8 之后，不构成重叠。

### 2.3 审计订正

- V5：桥 0x7c9442 到首个 ret 是 16 条指令（0x7c946d），不是卡面写的 14；直接调用目标确为 0x7c946e 与 0x7d06e8。主会话复算一致。
- V7：卡 B 直方图只在跨函数边界的朴素前 16 行窗口复现；严格窗口口径见 2.2，以严格口径为准。主会话独立复算 1681/1039/22/2/9/26/53/0。
- V8：不同立即数订正为 136；全局地址部分保持。
- V10：两卡结论相容。0x7c8e17 只接字节数，无类指针、vtable 索引或类型标识，静态字节证明的是通用调用接口；游戏自有部分在堆后端：0xb78b94/0xb78b98、0x87c584、0xb78b9c、0x87c2a8、0xb782c8 与 HeapAlloc/HeapFree 回退。不主张类专属接口或运行期身份。

## 3 控制与纪律

- 正控：0x7c8b3d stub 字节、0x7c8e17 调用数 2832、0x7c9442 两直接调用目标、0x7cd9f5/0x7cda56 在释放体与 0x7c946e 中共现。
- 负控：0x7c93e9 与 0x7c8e18 零直接调用；跨边界窗口订正后 0x816280 不再作为 0x7c8e17 实参。
- 所有数字先实测后写入；无 gamemd.exe 启动、无整段 capstone detail=True、无孤儿取证脚本。门禁/FACT_INDEX/不变量文件本轮未改。

## 4 产物与子代理用量

- 免费执行卡 #1505 20 轮 / 290 秒，无 OVERTIME，交付释放体证据与 REAL_GAME_ALLOCATOR。
- 免费执行卡 #1506 24 轮 / 227 秒，无 OVERTIME，交付调用面证据与 HETEROGENEOUS；其直方图被规则 D 复算订正。
- 审计卡 #1507 44 轮 / 831 秒，带 OVERTIME，交付 V1..V10 与三项订正。
- lead 脚本 lead_recompute.py、followup_recompute.py、audit_boundary_recompute.py 及输出均在 _r298/lead/。
