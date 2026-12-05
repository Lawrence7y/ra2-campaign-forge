# R323-R2-A 0x7d13fc 调用点与对象族属静态取证 SUMMARY

## 产物
- evidence.py：单次流式读取 TSV，一次写出全部结果；LF only，零 CR，零反引号。
- result.txt：138 行，含 SHA256、行数、正/负对照及 A1–A6 全部章节；LF only，零 CR，零反引号。
- SUMMARY_A.md：本文件。

## 输入核验
- corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，行数 1392706。
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，image base 0x400000。
- 正对照：0x7d13fc / 0x7d13f8 / 0x7d140b / 0x7d4881 / 0x7d4a6e / 0x7d58f6 / 0x7d48a0 / 0x7d4b26 / 0x7d596b 均命中预期行。
- 假地址负对照：0x7d13fa、0x7d13fd、0x7d48a1、0x7d596c 均 absent；0x7d140c 为真实中间指令（present），仅用于区分"非函数入口"。

## 关键发现
- A1：0x7d13fc 的严格 ret 归属为 0x7d13f7..0x7d140a，函数体仅 3 行（0x7d13f8 mov eax,[esp+4]；0x7d13fc mov [eax+0x50],0x87cb20；0x1403 mov [eax+0x14],1）。0x7d13fc 是函数内第二条指令，不是函数入口。
- A2：全语料直接 call 0x7d13fc 数量为 0。仅有 call 0x7d13f8 两处（0x7d13bf、0x7d144a）及 call 0x7d140b 十八处（含 0x7d4881、0x7d4a6e、0x7d58f6）。
- A3：因直接调用点数为 0，无可归因的 eax producer/参数_setup 行。间接路径上 0x7d140b 在 0x7d144a 调 0x7d13f8；三个链首在 0x7d140b 之后读取 [esi+0x50]。
- A4：0x7d13f8 两个调用者函数体内的直接 call 均不指向任何族属地址；但 0x7d140b 的 18 个调用者中，0x7d4881 同函数体含 0x7d48a0、0x7d4a6e 含 0x7d4b26、0x7d58f6 含 0x7d596b，均为 field-0x50 链本身。
- A5：PE raw32 锚点确认 0x7d13fc = c7405020（RVA/off 均 0x3d13fc）、0x7d144a = e8a9ffff（桥接 call 0x7d13f8）、0x7d4881/0x7d4a6e/0x7d58f6 = e885cbff/e898c9ff/e810bbff（均为 call 0x7d140b）。
- A6：**判定 H2（间接 helper only）**。0x7d13fc 属于 0x7d13f8 的 vptr-like 写 helper；三个 field-0x50 链通过 0x7d140b 再经 0x7d144a 调用 0x7d13f8，是间接共享，而非 H1 直接同族构造器链接，也不是 H3 不可判定。

## 边界
- 无运行时断言，无超出解码行的对象身份断言。
- 未启动 gamemd.exe；未使用 detail 全量反汇编；未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。

## 轮次
- requested turns 80。
- actual harness turns：未由环境提供（unavailable）。
- OVERTIME：无。
