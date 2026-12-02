# R264 B 报告：0xabefc0 / 0xabefc4 / 0xabf030 读写者定位（只读静态）

## 结论（6 行内）
- `0xabefc0`：R=0, W=1；写者实入口 `0x5b2d60`（启动表项内）→ **私有暂存**。
- `0xabefc4`：R=0, W=1；写者实入口 `0x5b2d00`（启动表项内）→ **私有暂存**。
- `0xabf030`：R=3, W=1；写入者已找到：`0x5b47c0` 的 `fstp`；全部 4 处实入口均在启动表项内 → **私有暂存**。
- 非启动表项读写者集合为空（0 个）；三个标量均非共享状态。
- 负控 `0xabf034` 在整段 .text 字节直搜命中 0 次（判据非恒真）。
- 0xabefd0 被 `0x5b2ca0`/`0x5b2d00` 同时读，证据为 3 处 `d0efab00` LE 立即数 + 对应反汇编。

## 取证环境与基准
- `EXE_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- `TEXT_SHA256=5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70`
- `.text` VA `0x401000` VSZ `0x3df38d`（RAWLEN 4060045）；全量反汇编解析 1,392,516 条指令，ret=31,085，int3=886。
- 启动表项集合：`.data 0x812004..0x815da0` 全 dword + `0x815dac` 起 4 dword，共 3947 项（与卡载前轮实测一致）。
- 函数入口推定：按 ret/int3 边界切分后跳过 nop/int3/hlt 填充到第一条实指令，避免把 nop 填充误当函数入口。

## 1. 三个地址在 .text 内 4 字节小端立即数全命中（读/写判定）
| 地址 | 命中 VA（立即数所在） | 指令 VA | 字节 | 反汇编原文 | R/W | 实函数入口 | 在启动表 |
|---|---|---|---|---|---|---|---|
| 0xabefc0 | 0x5b2d67 | 0x5b2d65 | `c705c0efab000000` | `mov DWORD PTR ds:0xabefc0,0x0` | W | 0x5b2d60 | 是 |
| 0xabefc4 | 0x5b2d21 | 0x5b2d20 | `a3c4efab00` | `mov ds:0xabefc4,eax` | W | 0x5b2d00 | 是 |
| 0xabf030 | 0x5b47e0 | 0x5b47de | `dd1d30f0ab00` | `fstp QWORD PTR ds:0xabf030` | W | 0x5b47c0 | 是 |
| 0xabf030 | 0x5b47f2 | 0x5b47f0 | `dd0530f0ab00` | `fld QWORD PTR ds:0xabf030` | R | 0x5b47f0 | 是 |
| 0xabf030 | 0x5b48a9 | 0x5b48a7 | `dc0d30f0ab00` | `fmul QWORD PTR ds:0xabf030` | R | 0x5b4890 | 是 |
| 0xabf030 | 0x5b4916 | 0x5b4914 | `dc3530f0ab00` | `fdiv QWORD PTR ds:0xabf030` | R | 0x5b4900 | 是 |

- 计数：abefc0 R=0/W=1；abefc4 R=0/W=1；abf030 R=3/W=1；无未分类项（other=0）。
- 0xabf030 的写入者此前未定位，本轮定位为 `0x5b47c0`（函数首指令 `fld QWORD PTR ds:0x7e1710`，经 `fadd st(0),st`、调用 `0x4cac40` 后 `fstp ds:0xabf030`），并非「无静态写点」。

## 2. 所属函数入口核对启动表项集合
- 全部命中所在实入口：`0x5b2d60`、`0x5b2d00`、`0x5b47c0`、`0x5b47f0`、`0x5b4890`、`0x5b4900`。
- 查询启动表项结果：六个入口全部 `True`（在 3947 项集合内）。
- 注意：若按 ret/int3 边界直接切分，会落在 nop 填充入口（如 `0x5b2d52`/`0x5b47b7`/`0x5b48f1` 均显示不在启动表内），这是假象；跳过填充后实入口均在表内。

## 3. 非启动表项读写者
- 个数：**0**。按判据（读写者集合 ⊆ 启动表项函数集合），三个标量均为私有暂存，不是共享状态。
- 因此无「非启动表项函数前 10 条反汇编」需列出。

## 4. 负控
- 将地址改为 `0xabf034` 在整段 .text 以 4 字节小端立即数直搜：**命中 0 次**。
- 说明本判据（字节立即数命中即定位读写点）不是恒真，正负控有效。

## 5. 0xabefd0 关系核对（字节级）
- 在 `0x5b2ca0` 范围：立即数 `d0efab00` 出现于 VA `0x5b2ca2`（指令 `0x5b2ca0`: `db05 d0efab00` = `fild DWORD PTR ds:0xabefd0`）与 VA `0x5b2cd2`（指令 `0x5b2cd1`: `a1 d0efab00` = `mov eax,ds:0xabefd0`）。
- 在 `0x5b2d00` 范围：立即数 `d0efab00` 出现于 VA `0x5b2d02`（指令 `0x5b2d01`: `a1 d0efab00` = `mov eax,ds:0xabefd0`）。
- 即 0xabefd0 被 `0x5b2ca0` 与 `0x5b2d00` 同时读（两函数各含读，其中 `0x5b2ca0` 内含两次读）。
- 是否等于「角度槽换算出的整数索引」：`0x5b2d00` 中 `mov eax,ds:0xabefd0` → `lea ecx,[eax*4+0]` → `fild ecx` → `fadd ds:0x7e1738` → `call 0x7c5f00` → `mov ds:0xabefc4,eax`。字节级上确认 0xabefd0 被用作整数索引（乘 4 取表项）并加上 `ds:0x7e1738` 的双精度常量后取整写入 0xabefc4；「角度槽」语义需该常量的静态值佐证，本轮未对 `0x7e1738` 取值做数值解析，故只确认整数索引换算链，角度语义保留为未取得项。

## 复算命令
- 主扫描：`cd .../B_pending && timeout 300 python3 scan_r264b3.py`（脚本 `scan_r264b3.py`，日志 `scan_r264b3.log`）。
- 字节直搜：`pe.get_data(.text)` + `struct.pack('<I',addr)` + `raw.find` 逐字节命中，再按反汇编文本 tab 列映射回指令起始。
- 反汇编解析：流式读 `/tmp/text_r264_a.txt`，按 `addr:\t bytes \t mnemonic` 三列切分（修复首版把 `fdiv` 的 `fd` 吞进字节列的 bug）。
- JSON：`census.json`、`rw_sites.json`、`negatives.json`（均由 v3 同步，含 meta/负控/fd0/nonstartup 证据）。
- 中间版本 `scan_r264b*.py/log`、`*_v3.json` 保留供审计追溯。

## 未取得项
- `ds:0x7e1738`、`ds:0x7edf58` 等常量数值未解析，故 0xabf030 的精确量纲（角度/弧度/格子尺度）与 0xabefd0 的「角度槽」语义未定性，本轮仅确认静态读写拓扑与整数索引换算链。
- 函数入口推定基于 ret/int3 + nop 填充跳过，未使用符号表；若存在非 ret 结尾的尾调用链，边界可能有偏差，但六个命中点的实入口均落在启动表项内，结论稳健。
