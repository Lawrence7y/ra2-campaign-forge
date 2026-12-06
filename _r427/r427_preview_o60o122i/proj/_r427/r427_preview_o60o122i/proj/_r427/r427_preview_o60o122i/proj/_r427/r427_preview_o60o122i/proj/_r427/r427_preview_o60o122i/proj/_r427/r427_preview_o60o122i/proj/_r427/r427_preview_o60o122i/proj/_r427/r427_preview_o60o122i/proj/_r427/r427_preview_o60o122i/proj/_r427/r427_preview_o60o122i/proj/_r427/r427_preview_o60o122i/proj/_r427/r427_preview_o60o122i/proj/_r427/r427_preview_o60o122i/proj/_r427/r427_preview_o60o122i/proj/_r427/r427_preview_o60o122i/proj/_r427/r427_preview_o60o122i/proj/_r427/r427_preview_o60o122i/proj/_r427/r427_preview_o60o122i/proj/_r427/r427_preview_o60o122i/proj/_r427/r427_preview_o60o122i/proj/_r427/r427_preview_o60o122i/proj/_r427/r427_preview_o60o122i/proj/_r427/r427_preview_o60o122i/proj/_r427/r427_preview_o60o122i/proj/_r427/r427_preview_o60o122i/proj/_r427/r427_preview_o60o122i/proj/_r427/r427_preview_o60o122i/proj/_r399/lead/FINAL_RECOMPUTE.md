# R399 主会话独立复算与裁决

日期：2026-12-06
对象：gamemd.exe 静态取证（R398 待办 1、2）

## 固定基准（主会话直接实测）
- SHA256 gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase 0x400000；.text VA 0x401000 raw 0x1000 rsize 0x3e0000；.data VA 0x812000 raw 0x412000 rsize 0x6c000
- wrapper 锚点 0x7c9430 14 字节 ff35c482b700ff742408e8030000；thunk 锚点 0x7d06e8 15 字节 a1c882b70085c0740fff742404ffd0
- all .text raw E8 rel32 to 0x7c9430 = 54；逐地址精确解码确认 = 54；无 0x7c9430 的 dword 指针命中
- 0x7d103d/0x7d338e 均为 83c60f，紧随 0x7d1040/0x7d3391 的 83e6f0；raw 83e6f0 全 .text 仅 5 处：0x7c94a7、0x7cffe5、0x7d0fee、0x7d1040、0x7d3391
- 符号表 token 7c9430、7c9442、7d06e8、b782c4、7d1040、7d3391、7d103d、7d338e 与两枚伪造 token 全部 0 命中

## 裁决 1：wrapper 0x7c9430 的直接调用者来源（Card A，任务 2317）
主会话独立重扫 54 个 exact E8 调用点，并逐地址以 detail=True、8 字节窗口解码确认全部为 call 0x7c9430。Card A 给出的来源分类分布经复算一致：register 34、immediate 18、caller_stack_slot 1、global_load 1；54 个来源指令的字节与指令边界均在主会话复算中 PASS。代表点：immediate 0x4086cf（6a12 push 0x12）、register 0x4086ef、caller_stack 0x7d0f55、global_load 0x7d4898。

结论：采纳 H2（forwarded/heterogeneous source）。0x7c9430 的入口参数槽没有统一立即数生产者；36 个转发类来源与 18 个立即数来源并存。R398 的 [esp+4] 栈深纠正保持不变：0x7c945d 推入的是 wrapper 调用者入参槽。

## 裁决 2：16 字节对齐值的消费类别（Card B，任务 2318）
两处零分支均为 test esi,esi；若为 0 则 push 1 / pop esi，再 add esi,0xf，再 and esi,0xfffffff0。主会话以 detail=False 有界窗口复算：AND 之后 0x7d1040 窗口中 esi 仅作为连续 push 调用参数出现（0x7d1043、0x7d1062、0x7d107d），0x7d3391 窗口中 esi 仅作为 push 参数与 cmp esi,-0x20 边界检查出现（0x7d33a3 之后的一段），没有 [esi...] 解引用，也没有 scaled index。Card B 的 exact_bytes 四项与 5 处 AND 命中均复算 PASS。

结论：采纳 H1（length/count alignment）。AND 后的 esi 按长度/计数值消费，而非指针或数组索引。若未来出现跨更长基本块的 [esi...] 使用证据，再升级此裁决。

## 子代理用量与产物
- 任务 2317（Card A）：请求 80 轮，harness 12 轮，自报 10 轮，无 OVERTIME；产物 _r399/carda/result.json、evidence.txt、SUMMARY_A.md；主会话复算 34 项全部 PASS。
- 任务 2318（Card B）：请求 80 轮，harness 16 轮，自报 10 轮，无 OVERTIME；产物 _r399/cardb/result.json、evidence.txt、SUMMARY_B.md、build_cardb.py；主会话复算与 Card B 14 项控制交叉一致。
- 本轮未启动 gamemd.exe，未整段 detail=True 扫描，未推断运行期值，未修改门禁/FACT_INDEX，收口前无孤儿进程。

## 写入纪律
本次主会话产物仅写 _r399/lead/lead_final_recompute.json、_r399/lead/FINAL_RECOMPUTE.md 及四件套追加文件。所有数字先实测再填，正反控结果见 lead_final_recompute.json（34/34 PASS）。
