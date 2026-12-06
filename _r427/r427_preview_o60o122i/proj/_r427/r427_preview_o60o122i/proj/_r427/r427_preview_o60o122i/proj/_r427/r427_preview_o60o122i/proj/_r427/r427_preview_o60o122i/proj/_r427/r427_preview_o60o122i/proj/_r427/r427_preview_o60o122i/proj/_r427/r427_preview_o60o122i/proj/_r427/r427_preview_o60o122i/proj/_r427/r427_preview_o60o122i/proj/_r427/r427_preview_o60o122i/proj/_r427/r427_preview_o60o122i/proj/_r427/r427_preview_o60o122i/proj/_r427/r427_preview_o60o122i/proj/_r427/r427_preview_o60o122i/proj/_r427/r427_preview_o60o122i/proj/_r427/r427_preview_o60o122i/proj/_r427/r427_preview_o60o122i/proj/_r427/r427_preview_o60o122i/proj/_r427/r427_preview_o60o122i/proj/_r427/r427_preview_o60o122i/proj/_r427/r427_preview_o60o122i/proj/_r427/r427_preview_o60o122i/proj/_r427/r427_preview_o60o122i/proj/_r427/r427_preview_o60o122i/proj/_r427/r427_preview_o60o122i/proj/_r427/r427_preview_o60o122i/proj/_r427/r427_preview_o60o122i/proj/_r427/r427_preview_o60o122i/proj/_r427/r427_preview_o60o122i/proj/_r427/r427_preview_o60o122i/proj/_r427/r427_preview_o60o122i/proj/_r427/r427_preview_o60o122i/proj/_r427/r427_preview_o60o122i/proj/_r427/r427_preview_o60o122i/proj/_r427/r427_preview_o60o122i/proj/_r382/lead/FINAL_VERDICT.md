# R382 Final Verdict

## Question and distinguishing observations

本轮两项静态主攻分别回答：

1. `0x7cbdaf` 前置的 `0x87beb8` 是什么？观察 `0x87beb8` 的 raw dword 是否精确指向 `.text` 代码入口，以及 `0x7cbdaf` 是否把该值当作间接调用目标。
2. `0x87c2a8` 是否仅是“文件映像中四个非零槽”的临界区数组？观察 48 槽边界、初始化/释放 API 与 71 个消费调用点的 immediate 索引是否全都落在初始化集合内。

## Card A (task 2252 retried as 2254)

- 调度卡：S382-R382-A，`work/cn:hy4flash-free`，申请 80 轮。
- 任务 2252：harness 3 轮，自报 2 轮，无产物，按免费卡失败规则退避后同卡重试。
- 任务 2254：harness 19 轮，自报 15 轮，无 OVERTIME；产物写入 `_r382/cardA/`。
- 结论 H1：`0x87beb8` 是 `.data` raw-mapped 静态 dword 表；前三项为 `0x7c8f46, 0x7c8f5d, 0x7c8f5d`，两项 `.text` 入口均可解码为代码；`0x7cbdaf` 在 `0x7cbdaf/0x7cbdb4/0x7cbdb6/0x7cbdb8` 依次为 `mov eax,[0x87beb8]` / `test eax,eax` / `je 0x7cbdba` / `call eax`，随后压入 `0x815dbc, 0x815da8` 并于 `0x7cbdc4` 调 walker `0x7cbed3`。
- 校正上一轮提示：卡面所称“compare with 0x812000”在 raw 中实际为 `0x7cbdce: push 0x812000`，不是 cmp；主会话已复算确认。

## Card B (task 2253)

- 调度卡：S382-R382-B，`work/cn:hy4flash-free`，申请 80 轮，harness 47 轮，自报 21 轮，无 OVERTIME。
- 结论 H2（限定判定）：结构证据支持有界临界区数组（`0x87c368 - 0x87c2a8 = 0xc0 = 48*4`；`0x7cd9f5` 零检查并调用 `InitializeCriticalSection`；`0x7cda56` 经 IAT `0x7e11ec` 调 `KERNEL32.dll!LeaveCriticalSection`；析构以 `0x87c368` 为界），但“文件映像四个非零槽就是唯一使用索引”的字面 H1 被否证：71 个 caller 中可 detail 解码的索引为 `{1,2,3,9,11,13,17,18,19,25,27}`，其中 `{2,3,11,18,19,25,27}` 不在文件映像初始化集合 `{1,9,13,17}` 内，且 21 个 caller 为寄存器/未知索引。
- 该结论不宣称运行期顺序，也不把文件映像初始值等同于运行期已初始化集合。

## Lead independent recomputation

`_r382/lead/lead_recompute.py.out.json`：31/31 PASS。主会话独立复算了 SHA256、image base、段表、9 组正控字节、负控、Card A 8 个 dword、`mov/test/je/call eax` 序列、两处代码解码、`0x812000` push 校正、Card B 48 槽非零集合、边界差、consumer 索引与 IAT 解码、import 解析、71/55 个 E8 调用点、两卡 verdict 与产物不变量。

## Scope controls

未启动 `gamemd.exe`；未对整段 `.text` 开 `md.detail=True` 一次性反汇编；未改门禁/FACT_INDEX；未触碰基线/锁/台账以外的本轮四件套写入；无运行期值推断；收口前无孤儿取证进程。
