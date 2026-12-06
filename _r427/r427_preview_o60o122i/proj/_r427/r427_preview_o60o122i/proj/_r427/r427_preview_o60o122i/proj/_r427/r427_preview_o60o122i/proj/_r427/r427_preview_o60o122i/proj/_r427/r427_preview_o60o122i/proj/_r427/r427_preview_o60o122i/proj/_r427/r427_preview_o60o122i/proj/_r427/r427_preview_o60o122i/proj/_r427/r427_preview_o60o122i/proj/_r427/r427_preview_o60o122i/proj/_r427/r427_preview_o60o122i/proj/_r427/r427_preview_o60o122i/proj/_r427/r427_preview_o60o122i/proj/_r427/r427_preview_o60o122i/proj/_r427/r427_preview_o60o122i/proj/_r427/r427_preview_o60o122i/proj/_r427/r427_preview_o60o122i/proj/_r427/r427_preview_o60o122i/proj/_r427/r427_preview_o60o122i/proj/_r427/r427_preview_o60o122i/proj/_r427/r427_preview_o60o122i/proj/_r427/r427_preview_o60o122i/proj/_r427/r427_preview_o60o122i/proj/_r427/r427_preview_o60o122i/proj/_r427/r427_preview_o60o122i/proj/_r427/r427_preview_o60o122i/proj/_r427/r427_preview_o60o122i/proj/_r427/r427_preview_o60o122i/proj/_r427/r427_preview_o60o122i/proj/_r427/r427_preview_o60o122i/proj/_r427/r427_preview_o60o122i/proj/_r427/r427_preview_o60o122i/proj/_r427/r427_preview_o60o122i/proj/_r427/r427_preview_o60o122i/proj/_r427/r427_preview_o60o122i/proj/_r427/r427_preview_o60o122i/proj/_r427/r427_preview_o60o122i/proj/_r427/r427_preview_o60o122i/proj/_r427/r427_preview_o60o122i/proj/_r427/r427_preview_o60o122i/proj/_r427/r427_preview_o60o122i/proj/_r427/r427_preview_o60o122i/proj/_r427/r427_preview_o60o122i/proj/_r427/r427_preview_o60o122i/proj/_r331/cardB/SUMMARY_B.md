# R331-B 总结

角色：R17 子代理（executor，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free）。请求轮次预算：80。实际使用：8 个 harness turns。无 OVERTIME。

## 产物
- _r331/cardB/evidence.py：单次流式 TSV 扫描生成全部报告，不常驻全量反汇编对象。
- _r331/cardB/result.txt：293 行，20341 字节，CR=0，反引号=0；corpus sha256 与 PE sha256 均写入且核验一致。
- 本 SUMMARY_B.md。

## 结论（B8）
VERDICT=H1 same immediate consumption pattern。两处调用点后均紧跟 pop ecx / pop ecx（0x7dc708、0x7dc709 和 0x7cd909、0x7cd90a），调用之后均未见 eax 使用；两处 strict caller body 内 field-0x50 命中数均为 0。不推断运行时对象身份或构造函数语义。

## 关键取证
- 精确行：0x7dc703 call 0x7d4a10（e80883ffff）、0x7dc708 pop ecx；0x7cd904 call 0x7d58f0（e8e77f0000）、0x7cd909 pop ecx；owner 入口 0x7d4a10、0x7d58f0 均为 push ebp。
- B1：0x7dc703 严格体 26 行（前 ret 0x7dc6f9，后 ret 0x7dc72b ret 4）；0x7cd904 严格体 80 行（前 ret 0x7cd80e，后 ret 0x7cd90b）。
- B3：两体调用窗口均在下一 ret 前自然终止，未触发 60 行截断。
- B4：两体 field-0x50 读/写计数均为 0；正对照在 owner 体内命中（各 2 条），假地址负对照全部未命中。
- B5：0x7cd904 有 6 条 reg-imm 写、6 条 absolute-global 写、1 条 fs:[0] 写；0x7dc703 三类写均为 0。
- B6：0x7dc703 owner 调用后有 2 条直接调用（0x7cbded、0x7dcd9c），0x7cd904 owner 调用后无调用。
- B7：四个锚点及两个 ret 边界的 RVA/文件偏移/raw32/dword0 已写入 result.txt；TSV 首 4 字节与 PE raw32 全部一致。
