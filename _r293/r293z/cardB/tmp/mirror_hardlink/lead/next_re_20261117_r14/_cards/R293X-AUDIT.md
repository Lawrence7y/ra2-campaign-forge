工作目录 /home/t628/projects/ra2-campaign-forge。纯只读跨家族审计，禁止启动 gamemd.exe，禁止修改任何文件（输出仅写 _r293/r293x/audit/ 下你自己的报告）。所有卡面文本无反引号。
审计对象：两张 hy4flash-free 执行卡 1222（_r293/r293x/cardA/）与 1223（_r293/r293x/cardB/）的结论及主会话复算（_r293/r293x/lead_recalc.py、lead_recalc.txt、lead_recalc_summary.json）。
数据：PE ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）；指令表 _r281_lead/insn.tsv（1392706 行，格式 VA hexbytes mnemonic operands，按 VA 升序）；RTTI out/reverse/symbols.json。
方法：一次脚本运行输出全部证据、统计、正反控；pefile 取 .text BASE=0x401000，raw 切片做字节权威；TSV 指令边界；call 目标 va+5+signed32；禁止整段 md.detail=True。

【R293X 跨家族审计 · 卡A/卡B 结论核验】
待核主张：
A1: 0x58bdc0 函数体 28 条，ret c3 在 0x58be15，前一 ret 0x58bdbf，+0x38 清零字节 894838，+0x4a=1 字节 c6404a01。
A2: 全 TSV E8 直达 0x58bdc0 调用者恰 4 个：0x578ea7/0x57a109/0x5856ff/0x585d4e。
A3: 写偏移并集为 23 个偏移（含 0x0/0xc/0x10..0x48 步长4 及 0x44..0x4b），缺口为 0x04..0x07 与 0x4c..0x4f 共 8 字节；注意卡A写 72/0x50 为主会话口径 23 个 dword 起点非字节数，请明确口径差异。
A4: 0x585d4e 函数 0x585cf9..0x585eda 对缺口字节写入数 0；调用后 20 条内唯一同对象写 +0x4a。
B1: 窗口 0x59e533..0x59e62f 为 70 条，PE/TSV 字节全匹配，ret 2，E8 6 个。
B2: 6 处 +0x38 访存地址与字节：0x59e57c 397138、0x59e581 897938、0x59e588 897838、0x59e5f7 397138、0x59e5fc 897938、0x59e603 897838；其中 4 处 ECX 基来自 [0xabed10] 网格槽，2 处 EAX 基来自 0x578290 队列弹出对象。
B3: 0x59e2ea 字节 8b4c1138；0x59e2f2 正确字节 8b4838（卡B已上报卡片原文 8b4038 为字面错误，主会话已订正）；负控 0x5f1966 字节 8b4e38 基 ESI，非同对象。
必做：逐条 A1..A4/B1..B3 独立复算并给 CONFIRMED/PARTIAL/REFUTED；特别验证 ECX/EAX 基址来源链是否真的分别到达 [0xabed10] 与 0x578290，而非仅按寄存器名猜测；若无法静态确定，明确静态不可判并说明缺什么证据；最后给 PASS/FAIL 计数与 sha256。报告无反引号。
