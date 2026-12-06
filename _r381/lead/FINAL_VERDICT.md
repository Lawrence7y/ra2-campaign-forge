# R381 Final Verdict

## 问题与判据

- 问题 A：在共享 walker 0x7cbed3 被 0x7cbdaf 族与 0x7cbe1c 族调用之前，压入 0x815da4/0x815da8/0x815dbc 与 0x815dc0/0x815dd4 的对象/参数来源是否可追到同一对象。
- 判据 A：若两族压栈 immediates、全局来源、push 顺序与栈清理约定不同，且无共同分配/字段来源，判 H1 独立链；若恢复出共同对象或共同字段来源，判 H2；否则 H3。
- 问题 B：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族对 BSS 0xb78bac/0xb78bb0 的访问格式与参数形状指向诊断/日志、回调/事件还是无关共享状态。
- 判据 B：格式说明符/宽度/输出光标与状态标志读写指向 H1；函数指针/事件码/对象派发与临界区同步指向 H2；参数形状不兼容且无共同派发指向 H3。

## 子代理交付

- 任务 2249（S381-R381-A，HY4-free 80 轮申请，harness 8 轮，自报 7 轮，无 OVERTIME）：判 H1。0x7cbdaf 链在 0x7cbdba/0x7cbdbf/0x7cbdc9 压 0x815dbc/0x815da8/0x815da4 并于 0x7cbdc4/0x7cbdd3 调 0x7cbed3；入口读 [0x87beb8] 并间接调用回调。0x7cbe1c 链在 0x7cbe86/0x7cbe97 压 0x815dc0/0x815dd4 并于 0x7cbe8b/0x7cbe9c 调同一 walker；使用 [0xb78204]、[0xb78bc0]、[0xb78bbc] 与 push 1/pop edi。唯一恢复出的共同点是通用 walker 本身。
- 任务 2250（S381-R381-B，HY4-free 80 轮申请，harness 13 轮，自报 12 轮，无 OVERTIME）：判 H1。四族形成同一 cdecl 格式说明符处理流水线；未发现函数指针或事件派发证据，BSS 0xb78bac/0xb78bb0 表现为格式状态标志而非计数器。6 个直接 E8 调用引用与 39 个 BSS 访问均经 detail 确认，20 项 invariants 全 PASS。

## 主会话独立复算

`_r381/lead/lead_recompute.py` 24/24 PASS（输出 `_r381/lead/lead_recompute.py.out.json`）：

1. 文件 SHA256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；ImageBase = 0x400000；.text/.data 段布局与卡面一致。
2. 8 组正控字节全部匹配；0xdeadbeef 未映射；伪造符号零命中。
3. 五个唯一 push 命中：0x7cbdba→0x815dbc、0x7cbdbf→0x815da8、0x7cbdc9→0x815da4、0x7cbe86→0x815dc0、0x7cbe97→0x815dd4，全部 detail 解码为 `push imm32`。
4. 四个 walker 直接调用：0x7cbdc4、0x7cbdd3、0x7cbe8b、0x7cbe9c，全部 detail 解码为 `call 0x7cbed3`。
5. BSS 原始 dword 命中 19/20 个，全部重同步 detail 解码为含 [0xb78bac] 或 [0xb78bb0] 内存操作数的指令。
6. 四族直接 E8 调用：0x7cca34←0x7cca2b；0x7ccb2e←0x7ccaf1/0x7cd2c1；0x7ccf44←0x7ccc6a；0x7ccffc←0x7ccdb6/0x7cceb4。
7. 子代理产物交叉核验：A 卡 verdict H1、5 条 push provenance；B 卡 verdict H1、39 条 BSS 访问、20/20 invariants。

## 终判

- **Q1 = H1**：两族在原始字节层可追为独立的对象/参数链；共享的 0x7cbed3 只是通用 dword walker，没有恢复出共同分配点、共同对象或共同字段来源。
- **Q2 = H1**：四族参数形状符合 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 的读写为格式状态标志；未发现函数指针/事件码派发证据。
- 未做运行期断言；未改门禁、FACT_INDEX、基线；未启动 gamemd.exe；未对整段 .text 开 detail=True；无孤儿进程。
