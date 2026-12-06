# R416 主会话独立复算结论

- 复算脚本：`_r416/lead/recompute.py`，日志：`_r416/lead/recompute.log`
- 结果：**65/65 PASS，FAIL 0**
- 基线：EXE SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`、`.text` SHA256 `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738` 不变。
- 方式：主会话另写脚本，直接从 gamemd.exe 字节重算；全节只用 `bytes.find` 线性字节扫描，仅命中点开 capstone detail；未启动 gamemd.exe。

## 任务 2370（Card A，HY4-free 请80/实际10轮/2.58min，无 OVERTIME）

- atexit 消费者循环所在函数入口实测 `0x7cbe1c`：前一条 `ret @0x7cbe1b`，入口首字节 `push edi`；次候选 `0x7cbe43` 直接 E8 调用数 0。
- 直接 E8 调用者集合实测：
  - `0x7c970c`：`[0x7c978e]`，1 处
  - `0x7c978a`：336 处
  - `0x7cbe56`（循环体内部）：0 处
  - `0x7cbe1c`（入口）：`[0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13]`，4 处
  - 交集 `callers(0x7c970c) ∩ callers(0x7cbe1c) = ∅`
- `0x7c970c` 函数体在 `ret @0x7c9789` 结束，体内无 `call/jmp` 到 `0x7cbe1c` 或 `0x7cbe56`；正控 `call 0x7d107d` / `call 0x7d0f45` 命中。
- 循环 8 条关键指令逐条复算：`mov eax,[0xb78bc0]` / `mov ecx,[0xb78bbc]` / `lea esi,[ecx-4]` / `call eax @0x7cbe73` / `sub esi,4` / `cmp esi,[0xb78bc0]` / `jae 0x7cbe6d @0x7cbe7e` 全部一致。
- 错锚 `0x7cbe57` / `0x7c970d` / `0x7c978b` 的 E8 调用数均为 0。
- 裁定：H1 的结构前提成立但交集判据否证；H2（0x7c970c 直接转入循环）与 H3（证据不足）均否证。注册与退场不在同一条 E8 直接调用者链上。

## 任务 2371（Card B，HY4-free 请80/实际16轮/3.58min，无 OVERTIME）

- 复现基线：`0x7ea584` 23 槽、`0x7ea5c4` = `0x7ea584+0x40` 且 7 槽逐字重叠第 16..22 槽、共享终止 `0x7ea5e0=0`；错锚 `0x7ea585/0x7ea5c5` 连续槽 0。
- 独立虚表实例 `0x7e16b0`：17 连续函数槽、终止 dword `0`、错锚 ±1 字节连续槽 0、前 16 槽逐字一致、与 `0x7ea584` 23 槽零重叠；`c706b0167e00` 写回 6 处 `[0x4019a6,0x473a12,0x473a4f,0x473a9b,0x535a76,0x75951e]`。
- 首槽 `0x4019a0` 构造子实测：`push esi` → `mov esi,ecx` → `c706b0167e00 mov [esi],0x7e16b0` → `c70668167e00 mov [esi],0x7e1668`，同一 `this` 依次写两张不同 vptr，构成多 vptr/多重继承构造写回形态；`0x7e1668` 独立起 17 槽但其终止 dword 非 0，结构判定与 `0x7e16b0` 不同。
- 全节聚合复算：原始 `c705/c706` 模式 4001 处；经 imm 落在 `.rdata` 且指令边界确认者 2192 处；其中 ≥8 连续槽候选 216 个地址、写回 768 条（`c705` 37 + `c706` 731），与卡面一致。
- 排除 `0x7ea584..0x7ea5df` 表内漂移后 214 个候选；按卡面 strict（终止 dword=0 + 错锚 ±1 字节清零）主会话复算为 98 个，子代理证据内部出现 94 与 92 两个不一致计数，故 92/86 不作为精确值采信；`0x7e16b0` 在全部严格集合中。
- 裁定：H1（存在独立于 `0x7ea584` 的结构完整虚表）成立，H2/H3 否证。子代理证据中自设的 `STRICT_COUNT 0` 额外要求 `.rdata` 对齐引用 ≥1，与卡面判据不同，仅属统计口径差异，不影响 H1 实例结论。

## 边界与禁区

- 未启动 gamemd.exe；未对整段 `.text` 开 `detail=True`；未改门禁/FACT_INDEX；未猜测符号名/类名；无孤儿取证进程。
- 全部事实仅落 `_r416/`，本轮不建 V659 版本目录、不改 FACT_INDEX_CURRENT.md。
