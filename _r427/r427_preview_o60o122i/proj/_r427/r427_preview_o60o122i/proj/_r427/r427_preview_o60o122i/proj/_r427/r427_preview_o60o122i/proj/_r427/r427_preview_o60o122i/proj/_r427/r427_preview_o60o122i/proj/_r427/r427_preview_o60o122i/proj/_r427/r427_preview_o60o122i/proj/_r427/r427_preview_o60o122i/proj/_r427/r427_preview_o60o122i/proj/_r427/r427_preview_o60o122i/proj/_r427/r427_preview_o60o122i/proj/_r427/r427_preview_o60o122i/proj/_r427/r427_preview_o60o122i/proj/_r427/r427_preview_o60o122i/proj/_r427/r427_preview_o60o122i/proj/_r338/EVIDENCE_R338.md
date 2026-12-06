# R338 静态取证证据：0x14 记录生产端与增减体调用者

日期：2026-12-05。范围：t628 本机静态取证，未启动 gamemd.exe，未做动态推断，未改门禁或 FACT_INDEX。

## 问题与区分观察

Q1：0xb78b98 指向的 0x14 步长记录数组中，字段 +0xc 与 +0x10 由谁写入，是否来自 VirtualAlloc 与 HeapAlloc。区分观察：同一个 ret 有界函数内若出现两条分配的 EAX 分别落到 [reg+0xc] 与 [reg+0x10]，则支持“生产端建立地址区间”；若只有消费者读字段而不能定位写者，则否定。

Q2：0xb78b94 四个写者所在函数分别由谁调用，哪条链插入记录、哪条链移除记录。区分观察：若 inc 体先构造字段再增加计数、dec 体先清位摘链再减少计数，则支持插入与删除分工；若同一重置路径同时调用多体且无字段变化，则否定分工。

## 语料与工具

- PE：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；.text VA 0x401000，raw 0x1000，raw size 0x3e0000。
- 解码语料：_r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，物理行 1392706，解析失败 0。
- 主会话独立复算：_r338/lead_recompute.py 与 _r338/lead_recompute.txt，244 行，CR 0；另一次规则 D 检查脚本 25/25 PASS。
- 免费 HY4 执行卡 A：任务 2102，10 轮，3.55 分钟，申请 80 轮，无 OVERTIME；交付 _r338/cardA/SUMMARY_A.md、collected.json、detail.json、final.json、disasm_lite.bin。
- 免费 HY4 执行卡 B：任务 2103，16 轮，3.32 分钟，申请 80 轮，无 OVERTIME；交付 _r338/cardB/SUMMARY_B.md、forensic.py。
- 两卡报告 CR 0、反引号 0。MAX_SUBAGENTS=3，并发两张执行卡，无审计卡；主会话规则 D 亲自复算全部关键结论。

## Q1：生产端建立 +0xc/+0x10 地址区间

裁定 H1/H2 成立，H3 部分成立。0xb78b98 是 0x14 步长记录数组基址：0x7cf78c HeapAlloc 结果在 0x7cf794 写入 [0xb78b98]；扩容路径 0x7cfe44 call dword ptr [0x7e12a4] 解码为 KERNEL32.dll HeapReAlloc，结果在 0x7cfe55 写回 [0xb78b98]。

生产函数体在 0x7cfe1c..0x7cfecc，关键逐行解码：
- 0x7cfe1c mov eax, dword ptr [0xb78b94]，字节 a1948bb700；0x7cfe21 mov ecx, dword ptr [0xb78b84]，字节 8b0d848bb700。
- 0x7cfe2b cmp eax, ecx；0x7cfe2d jne 0x7cfe5f；满容量时 0x7cfe2f lea eax,[ecx+ecx*4+0x50]、0x7cfe33 shl eax,2 计算新容量，0x7cfe36 push eax，0x7cfe37 push [0xb78b98]，0x7cfe3e push [0xb78b9c]，0x7cfe44 call HeapReAlloc，0x7cfe4e add [0xb78b84],0x10，0x7cfe55 mov [0xb78b98],eax。
- 0x7cfe6c lea eax,[eax+eax*4]；0x7cfe75 lea esi,[ecx+eax*4]，即 esi 指向第 eax 个 0x14 字节记录。
- 0x7cfe78 ff1578127e00 call dword ptr [0x7e1278] = KERNEL32.dll HeapAlloc；0x7cfe80 894610 mov dword ptr [esi+0x10],eax，把分配结果写入记录 +0x10。
- 0x7cfe85 push 4，0x7cfe87 push 0x2000，0x7cfe8c push 0x100000，0x7cfe91 push edi；0x7cfe92 ff1594127e00 call dword ptr [0x7e1294] = KERNEL32.dll VirtualAlloc；0x7cfe9a 89460c mov dword ptr [esi+0xc],eax，把保留区首址写入记录 +0xc。
- 0x7cfeb3 or dword ptr [esi+8],0xffffffff；0x7cfeb7 mov [esi],edi；0x7cfeb9 mov [esi+4],edi；0x7cfebc ff05948bb700 inc dword ptr [0xb78b94]；0x7cfec2 mov eax,[esi+0x10]；0x7cfec5 or [eax],0xffffffff；0x7cfec8 mov eax,esi；0x7cfecc ret。

这与 R337 的释放侧相闭合：0x7cf7f6 mov eax,[ecx+0x10]、0x7cf7fb sub esi,[ecx+0xc]、0x7cf805 shr esi,0xf，即 +0xc/+0x10 构成 0x1000 页粒度地址区间。H3 所称“0x7cf7bd 的调用点是消费者”仅部分成立：全语料 3 处直接 call 0x7cf7bd（0x7c93f9 e8bf630000、0x7d0f88 e830e8ffff、0x7d108a e82ee7ffff）周围均没有记录字段写入；字段写入只在生产函数 0x7cfe80 与 0x7cfe9a 两处显式出现。另一处 VirtualAlloc 0x7cff1e 属于另一个子分配器，不使用本记录字段。

计数与正反控：0xb78b98 引用 13，0xb78b94 引用 16，0xb78b84 引用 3，0xb78b90 引用 21；VirtualAlloc IAT 直接 call 2；HeapReAlloc IAT 0x7e12a4 解析为 KERNEL32.dll HeapReAlloc；原始字节 2b500c 计数 1、ff1594127e00 计数 2、a3988bb700 计数 2、ff05948bb700 计数 1；0x401000 起始 16 字节 5356578bf1ba00400000e8f16000008d 不含相关写者。

## Q2：增减体调用者与插入删除分工

裁定 H1 成立。必须先纠正 card B 的措辞：0x7cf79b、0x7cf7e7、0x7cfe1b、0x7d02bd 都是前一体尾部 ret 字节，真实函数入口分别是 0x7cf79c、0x7cf7e8、0x7cfe1c、0x7d02be；直接 call 只指向 0x7cf7e8 与 0x7cfe1c。

- inc 写者 0x7cfebc 所在体 0x7cfe1c..0x7cfecc，唯一直接调用点 0x7cfbdf，字节 e838020000，上层 ret 有界调用者 0x7cfb13..0x7cfe1b。调用前 0x7cfbd0 cmp [ebx+8],0、0x7cfbd6 add ebx,0x14 做 0x14 步长空槽扫描；仅当扫描到数组末端才调用 inc 体，结合 Q1 体内先分配字段再 inc，判为插入侧。
- dec1 写者 0x7cfae1 所在体 0x7cf7e8..0x7cfb12，三个直接调用点：0x7c9406 e8dd630000、0x7d0fd8 e80be8ffff、0x7d101c e8c7e7ffff。0x7c9406 前序 0x7c93f9 调 0x7cf7bd 取得待删记录，成功则 0x7c9406 调删除体；0x7d0fd8/0x7d101c 前序出现 0x7d0fcf/0x7d1013 call 0x7d0a20、0x7d0fd4/0x7d1018 push ebx、0x7d0fd5/0x7d1019 push [ebp+0xc]，再进删除体。删除体内部 0x7cf719/0x7cf724 将 +0xc 交给 VirtualFree，0x7cf728 将 +0x10 交给 HeapFree，0x7cfae1 dec [0xb78b94]，判为移除侧。
- and 写者 0x7cf7a3 所在体 0x7cf79c..0x7cf7bc 清零 0xb78b90、0xb78b94、0xb78b8c 与 0xb78b84，是纯重置，不属于插入/删除分工。
- dec2 写者 0x7d0381 所在体 0x7d02be..0x7d038e，lite 语料中零直接 call；同体 0x7d02d6 shl ecx,0xf、0x7d02d9 add ecx,[eax+0xc]、0x7d02e2 call dword ptr [0x7e1290] = VirtualFree，删除单个保留页片段，但具体调用者未解析，不能推定为未使用。

原始字节控制：ff05948bb700 出现 1 次且解码为 0x7cfebc inc；ff0d948bb700 出现 2 次，分别是 0x7cfae1 与 0x7d0381 的 dec；0x401000 起始 16 字节不是相关写者。

## 主会话规则 D 复算

语料与 PE 双 sha256 PASS；物理行 1392706、解析失败 0 PASS；IAT 0x7e12a4 HeapReAlloc、0x7e1294 VirtualAlloc PASS；8 条生产/扩容/写字段指令逐字节 PASS；7 条直接 call 的字节与目标 PASS；原始字节计数与 0x401000 负控 PASS；两卡报告卫生 PASS。合计 25/25 PASS，无审计员结论被直接采信。

## 未排除与限制

- 运行时通过基址间接改写 +0xc/+0x10 无法静态排除；全语料显式写仅两处且都在生产函数内。
- 0xb78b9c heap handle 的来源未在本轮追；0x7d02be 与 0x7cf79c 的间接调用者未解析。
- dec1 体 0x7cfae1 附近 [base+index*4+0xc4] 位操作可能属于二级稀疏索引，本轮不把它等同于 0x14 数组本身。
- 本轮未启动 gamemd.exe、未整段 detail 反汇编、未做动态推断、未改门禁或 FACT_INDEX；无孤儿取证进程。
