# 卡 R293AN-B · 静态本体：0x87e8b8 五目标 callers 的 ecx 来源独立检验

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：R293AM 复算得出 0x87e8b8 族直接 E8 目标集合 S8={0x42a6d0,0x42ac00,0x42c1c0,0x42c900,0x42d170}，与 0x87f7e8 族 S7 交集为 0；但 R293AH 显示三处构造点把 this 装入 ebx/esi/ebp 而非 ecx。S8 的 5 个直接调用点是否真的由 0x87e8b8 对象（ecx）触发，还是仅因最近 ecx 装载模式的巧合？
区分观察：若对 0x42a6d0、0x42ac00、0x42c1c0、0x42c900、0x42d170 的每个 E8 caller 回溯前 12 条指令，至少半数最近 ecx 写者是 b9 b8 e8 87 00（mov ecx,0x87e8b8），则 S8 由该全局对象触发有静态证据；若最近 ecx 写者全为 mov ecx,[reg] 或 mov ecx,reg 且无 b9 装载，则 S8 只是全局目标集合，不得断言由 0x87e8b8 实例触发。反向控制：对 S7 中 0x5bda80 的 E8 caller 做同样回溯，应出现 b9 e8 f7 87 00。

## 任务（一次命令产出全部）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表三项；打印 0x7e195c 32 槽原始 dword 与基表写点作基线。
2. 一次流式扫描 insn.tsv：对 5 个 S8 目标分别解析所有 E8 相对调用（rel32 = next_va - 5 + disp），输出每个 caller VA、call 指令裸字节、解析目标、caller 前 12 条指令中最近 ecx 写者（包括 b9 imm32、8b /r、89 /r、8d /r）VA/裸字节/助记/操作数；按目标统计 b9b8e88700 装载者与 mov ecx,[reg] 者数量。
3. 对 S8 五个目标汇总：总 caller 数、b9b8e88700 最近写者数、mov ecx,[reg] 最近写者数、其他最近写者数、无可判定写者数；列出每个 caller 的完整回溯（最多 12 行）供核对。
4. 对 S7 中 0x5bda80 的 E8 caller 做同样回溯，统计 b9e8f78700 最近写者数与总数，作为正控。
5. 正负控：正控至少 8 条（两个 SHA256、TSV 行数、三段段表、0x7e195c 表、S8 五目标存在、0x42d170 的 18 caller 复算、S7 正控目标存在）；负控至少 4 条（一个随机目标零 caller、0x42d170+1 非对齐零命中、一个不含 b9 装载的随机 caller、一个不在 .text 的伪目标）。
6. 输出 _r293/r293an/cardB/report.txt 与 summary.json（每任务 key、数字、逐 caller 回溯、正负控、未决项），不得改仓库既有文件。

## 输入
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 基准 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，sha256 基准 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 上轮证据 _r293/r293am/EVIDENCE_R293AM.md（S7=212/S8=5/交集=0）与 _r293/r293ah/EVIDENCE_R293AH.md（三处 this 构造写），必须独立复算，禁止照抄数字。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，全段扫描只用流式 TSV。所有数字实测，不预估；不给函数定名或把启发式当事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293an/cardB/。最后一行 DONE。
