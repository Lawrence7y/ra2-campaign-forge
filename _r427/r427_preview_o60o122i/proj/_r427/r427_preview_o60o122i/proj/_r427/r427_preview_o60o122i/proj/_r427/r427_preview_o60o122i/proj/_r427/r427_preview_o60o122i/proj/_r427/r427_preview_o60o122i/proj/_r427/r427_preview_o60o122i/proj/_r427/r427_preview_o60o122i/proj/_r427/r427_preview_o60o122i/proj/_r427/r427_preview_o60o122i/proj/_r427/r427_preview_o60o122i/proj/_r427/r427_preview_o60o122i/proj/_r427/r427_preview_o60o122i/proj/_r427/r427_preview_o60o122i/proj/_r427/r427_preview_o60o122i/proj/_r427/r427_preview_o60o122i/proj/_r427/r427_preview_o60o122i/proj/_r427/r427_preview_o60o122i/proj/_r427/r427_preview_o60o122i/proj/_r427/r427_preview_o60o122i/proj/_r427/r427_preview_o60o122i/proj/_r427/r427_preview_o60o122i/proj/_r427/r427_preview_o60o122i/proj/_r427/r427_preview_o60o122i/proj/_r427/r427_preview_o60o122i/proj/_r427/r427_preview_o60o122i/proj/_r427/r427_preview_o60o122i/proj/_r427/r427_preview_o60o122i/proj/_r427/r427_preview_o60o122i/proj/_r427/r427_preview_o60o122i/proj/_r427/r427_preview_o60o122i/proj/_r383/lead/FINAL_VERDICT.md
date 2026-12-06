# R383 Final Verdict

## Question and distinguishing observations

本轮两项静态主攻延续 R382 的两条链，分别回答：

1. `0x87beb8` 回调表前两项 `0x7c8f46` / `0x7c8f5d` 是什么代码？观察有界 detail 解码是否揭示低层 thunk 的结构（call/fnclex/写全局 dword）或 printf 类调用与 .rdata 格式串。
2. `0x87c2a8` 临界区数组文件映像外的索引 `{2,3,11,18,19,25,27}` 从何而来？观察这些调用点的有界上游是否存在到 `0x7cd9f5` 初始化器的直接 E8 路径，以及是否出现第二种表基/缩放/偏移。

## Card A (task 2256)

- 调度卡：S383-R383-A，`work/cn:hy4flash-free`，申请 80 轮。
- harness 16 轮（自报 15 轮），无 OVERTIME；产物写入 `_r383/cardA/`。
- 结论 H1（限定）：`0x7c8f46` 在首个 ret 前解码为 `call 0x7c8f5e` / `call 0x7ceaff` / `mov [0xb781a0],eax` / `call 0x7ceaaf` / `fnclex` / `ret`；其首个直接 callee `0x7c8f5e` 写 `mov [0x87c4d4],0x7ceb82`；`0x7c8f5d` 自身是单条 `ret`。零格式串 push、零 printf 类调用，判 H1 低层 thunk 加空回调，拒绝 H2 与 H3。
- `0xb781a0` 是 BSS 无 raw 字节，写指令本身在 .text；`0x87c4d4` 是 raw-backed .data，由直接 callee 写入。

## Card B (task 2257)

- 调度卡：S383-R383-B，`work/cn:hy4flash-free`，申请 80 轮。
- harness 33 轮（自报 22 轮），无 OVERTIME；产物写入 `_r383/cardB/`。
- 结论 H1：`0x7cda56` 的 71 个直接 E8 调用点全部 detail 验证，`0x7cd9f5` 的调用点 55 个。立即数索引 `{1,2,3,9,11,13,17,18,19,25,27}` 中的 7 个文件映像外索引全部在 `[0,47]` 内；各调用点有界窗口均含到 `0x7cd9f5` 的直接 E8。全部 detail 验证的缩放地址表达式仅使用 base `0x87c2a8`、scale 4、零偏移，无第二表基/缩放/偏移。判 H1 同一惰性初始化种群，拒绝 H2 与 H3。不宣称运行期顺序或初始化时机。

## Lead independent recomputation

`_r383/lead/lead_recompute.py.out.json`：31/31 PASS。主会话独立复算了 SHA256、image base、段表、9 组正控字节、负控、Card A 两入口逐指令解码及 callee 全局写入、Card B 的 71/55 个 E8 调用点集合、每个索引的 source 指令严格相邻验证、索引集合、7 个额外索引的上游初始化器 E8、两卡 verdict 与产物不变量。

复算中发现并修正了主会话脚本自身的多处错误（段名解析、E8 VA 映射、十进制立即数解析）；修正后两卡全部主张均通过严格复算，无反例。卡面 H1 结论成立。

## Scope controls

未启动 `gamemd.exe`；未对整段 `.text` 开 `md.detail=True` 一次性反汇编；未改门禁/FACT_INDEX；无运行期值推断；收口前无孤儿取证进程。
