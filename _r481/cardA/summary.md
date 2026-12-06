# S481-R481-A · PEB_LDR_DATA / LDR_DATA_TABLE_ENTRY 静态链证据 — 结论

## 判定：**H4 — 无相关静态证据**

`gamemd.exe` 的 `.text` 中没有以硬编码偏移读取 PEB 的 Ldr 指针的站点：
FS:[0x30]（moffs `64 A1 30 00 00 00` 与 modrm `64 8B 05 30 00 00 00`）在 `.text` 和**整个文件**中均为 **0 命中**；FS:[0x18] 同样为 0。
因此不存在可锚定的 PEB→PEB_LDR_DATA(+0x0C)→链表遍历链，H2/H3 均不成立。运行期若存在 PEB 遍历，必然由 CRT/外部库完成，或经非硬编码方式间接取得（本卡静态证据无法覆盖）。

依据调度卡明确纪律：“正控：已知 fs:[0x30] 或 fs:[0x18] 序列必须 >0（若实测为 0 就如实写 H4，不得编造）。”实测真实文件中两类锚点均为 0，因此写入 H4。为证明检测器未失效，另加了**合成正控**（把已知 `64 A1 30 00 00 00` / `64 A1 18 00 00 00` 字节序列送入同一 `bytes.find` + Capstone detail 流程），两项均 =1，`ASSERT_POS_DETECTOR_WORKS=True`。

## 二进制事实（全部实测）

| 字段 | 值 |
|---|---|
| 路径 | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`（`ra2youli/gamemd.exe` 为同一 inode 软链副本） |
| SHA-256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| 大小 | 4,825,360 字节 |
| ImageBase | `0x400000` |
| `.text` | VA `[0x401000, 0x7e1000)`，raw `0x1000`，size `0x3e0000` |

段表（name / VA / VSize / rawOff / rawSize / chars）：
`.text 0x1000 0x3df38d 0x1000 0x3e0000 0x60000020`；
`.rdata 0x3e1000 0x30074 0x3e1000 0x31000 0x40000040`；
`.data 0x412000 0x367be4 0x412000 0x6c000 0xc0000040`；
`.rsrc 0x77a000 0x18128 0x47e000 0x19000 0x40000040`；
`.detour 0x793000 0x2718 0x497000 0x3000 0xc0000040`。

## 原始字节 / 解码扫描

- 精确 `64 A1 30 00 00 00`：`.text` 命中 **0**，全文件命中 **0**。
- `64 A1 18 00 00 00`：`.text` **0**，全文件 **0**。
- `64 8B 05 30 00 00 00` / `64 8B 05 18 00 00 00`：`.text` **0**，全文件 **0**。
- `.text` 中 `64 A1` 前缀共 **56** 处，Capstone detail 解码后全部为 FS 大偏移读取（如 `0x41f344 mov eax, fs:[0xa8b210]`、`0x469041 mov eax, fs:[0xa8b230]`、`0x569762 mov eax, fs:[0xabd480]` 等），**无一处**为 `fs:[0x30]` / `fs:[0x18]`。完整 56 项见 `evidence.json → fs_a1_inventory`。
- 64 KiB 分块 lite 线性扫描共 1,150,117 条指令，其中 operand 含 `fs:` 的 18 条：`0x6bb9af mov eax, fs:[0]`、`0x6bb9b6 mov dword ptr fs:[0], esp`、`0x6bbe46/0x6bbec6/0x6bc32a/0x6bd874/0x6bd894/0x6be166 mov dword ptr fs:[0], ecx`、`0x7d10d1 mov eax, fs:[0]`、`0x7d10d8 mov dword ptr fs:[0], esp`、`0x7d1258 mov dword ptr fs:[0], ecx`、`0x7d9738 mov eax, fs:[0]`、`0x7d973f mov dword ptr fs:[0], esp`、`0x7d9866 mov dword ptr fs:[0], ecx`（典型的 SEH 安装/拆除），另有 4 条位于 `0x645bfa/0x645c22/0x64b1ee/0x64b232` 的乱序字节解码噪声（如 `add byte ptr fs:[edi-0x3aff9ba5], bh`）。**FS 段只用于 SEH（fs:[0]），未用于 PEB。**

由于锚点命中数为 0，工作项 3/4（+0xC 近邻、每命中前后 8 条 detail）无站点可输出；脚本中以 `sites: []` 和零计数如实落盘。

## 独立字段统计（无锚点情况下的全局背景）

| 模式 | `.text` 全局 | ±256B of FS:[0x30] |
|---|---:|---:|
| `[reg+0x0C]` 类指令（lite） | 13,365 | 0 |
| 模块名字段偏移 `+0x24/+0x28/+0x48/+0x4C` | 18,787 (`0x24`:7097, `0x28`:6338, `0x48`:3141, `0x4C`:2211) | 0 |
| 链表后继写入 `[reg]` / `[reg+4]`（按写目的操作数粗筛） | 8,807 | 0 |

这些字段偏移单独看在 `.text` 中大量存在（多为其他结构体访问），但**没有任何一处能与 FS:[0x30] 锚点在同一 256 字节窗口内闭合**，因此不能支撑 H2。H2 闭合站点数 = **0**。

## 自检（断言全部由脚本输出）

| 断言 / 反控 | 值 | 期望 | 结论 |
|---|---:|---:|---|
| `neg_shift_plus1`（错锚 +1） | 0 | 0 | PASS |
| `neg_shift_plus2`（错锚 +2） | 0 | 0 | PASS |
| `neg_last_byte_01`（末字节 01） | 0 | 0 | PASS |
| `neg_deadbeef` | 0 | 0 | PASS |
| `assert_neg_all_zero` | True | True | PASS |
| `pos_synthetic_fs30_raw_hits` | 1 | >0 | PASS |
| `pos_synthetic_fs30_capstone` | 1 | >0 | PASS |
| `pos_synthetic_fs18_capstone` | 1 | >0 | PASS |
| `assert_pos_detector_works` | True | True | PASS |
| `assert_real_fs30_absent` | True | True | PASS（决定 H4） |
| `assert_real_fs18_absent` | True | True | PASS（决定 H4） |

说明：正控采用合成已知字节而非真实文件——真实文件两类锚点为 0 是本次调查的**结论本身**，不能伪造为 >0；合成正控保证“若为 0 是数据事实而非脚本失效”。

## 复算命令

```bash
cd /home/t628/projects/ra2-campaign-forge/_r481/cardA
python3 forensic.py > forensic_stdout.txt 2>&1
cat forensic_stdout.txt
sha256sum forensic_stdout.txt evidence.json summary.md
```

预期关键行：`VERDICT: H4 -- no FS:[0x30] anchor (moffs or modrm) exists in .text`；
`RAW SCAN 64a130000000 : 0 hit(s)`；四个 assert 均为 True。
`forensic_stdout.txt` SHA-256（本次运行）= `be2052c542fc912ade7d4e759f806420b5ee36ed6ed8c1f227d48a9b4f05f174`，66 行 / 4,348 字节。

## 仍缺证据 / 边界

- 静态证据只能证明“没有硬编码 FS:[0x30]/[0x18] 锚点”；不能证明运行期 PEB_LDR_DATA 完全未被使用（CRT 可能通过其他入口取得 PEB，或编译器生成了本卡未覆盖的编码）。
- `[reg+0x24]/[0x28]/[0x48]/[0x4C]` 与 `[reg]/[reg+4]` 的全局统计是**弱信号**：缺少锚点关联时，无法区分这些偏移是 LDR 模块名还是无关结构体。
- 未做动态注入（卡明确禁止）；未启动 `gamemd.exe`。
- 偏移 0x24/0x28/0x48/0x4C 沿用调度卡给定的 LDR_DATA_TABLE_ENTRY 布局；不同 Windows 版本的结构体布局差异未在本卡中解析。
