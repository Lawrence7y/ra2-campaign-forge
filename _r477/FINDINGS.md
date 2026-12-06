# R477 GetTickCount 静态取证结论（主会话复算）

- 目标：验证 KERNEL32!GetTickCount 调用链是否存在及形态。
- 待回答问题：IAT 槽 0x7E1138 是否有真实 ff15 调用；判据为 import 表独立解析 + 裸锚唯一性 + 逐站点 detail 解码。
- 结论：H2（按本轮 H1=唯一 / H2=多处 / H3=无 的定义），.text 有 5 处真实 call [0x7E1138]。卡 B 的 H1 使用不同定义（有调用即 H1），事实层面与卡 A/主会话一致。

## 实测数据

- EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；ImageBase=0x400000；KERNEL32 imports=162。
- OFT RVA=0x793150，FT RVA=0x3e10d0，idx=26，name=GetTickCount，hint=0x16d，IAT VA=0x7e1138（文件偏移 0x3e1138）。
- 裸锚 ff1538117e00 精确命中：全文件 7，.text 7；前缀分类 ff15=5, 8b1d=1, ff25=1。
- 反控：+1=0, +2=0, 末字节01=0, deadbeef=0；正控 HeapFree idx=107 VA=0x7e127c hits=4。

## 调用站点（call 指令地址）与 EAX 首消费

- 0x52fdee bytes=ff1538117e00 EAX首访问=0x52fdf4 mov dword ptr [0xa8ed94], eax (read)
- 0x60a9d2 bytes=ff1538117e00 EAX首访问=0x60a9dc mov dword ptr [esi + 0x9c], eax (read)
- 0x615799 bytes=ff1538117e00 EAX首访问=0x6157ab sub eax, edx (write)
- 0x615c67 bytes=ff1538117e00 EAX首访问=0x615c79 sub eax, edx (write)
- 0x7958b5 bytes=ff1538117e00 EAX首访问=0x7958bb push eax (write)

## 交叉引用与仍缺证据

- 以“E8 直接指向 call 指令地址”为口径，5 站点的精确站点入站计数均为 0（调用者一般指向函数入口，而非函数内部站点）；这不是函数无调用者的证据。
- 函数入口定位与入口级 E8 入站计数：卡 A 给出基于 aligned_window_start_no_ret 的起点/终点，但主会话复算发现 .text 线性扫描在 0x609002 等无效字节处提前终止，函数边界与入口级 E8 计数暂列为“仍缺稳定证据”，不写入 FACT_INDEX，不预估。
- 卡 B 指出整段 disasm_lite 会在 0x46F5A0 因 HLT/无效字节提前终止；本轮核心站点通过原始字节搜索 + 逐站点 detail 解码闭合，未依赖整段线性覆盖。

## 子代理交付

- 任务2573（HY4-free 执行卡A）：25轮/5.82分，产物 cardA_forensic.py/cardA_evidence.txt/cardA_summary.md，自测 23/23 PASS。
- 任务2574（HY4-free 执行卡B）：28轮/7.05分，产物 cardB_forensic.py/cardB_evidence.txt/cardB_summary.md；其分块 resync 发现与逐站点验证已纳入本结论。
- 主会话规则D复算：_r477/main_recompute.py 与 main_recompute.txt。

未启动 gamemd.exe；未整段 detail=True 一次 disasm；无后台孤儿进程。
