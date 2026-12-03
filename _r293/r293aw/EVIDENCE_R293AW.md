# EVIDENCE_R293AW — 0x5bda80 的十二个直接 call 宿主函数与九表族基址引用核验

## 0. 结论（待主会话规则 D 复算）

**维持「同值巧合，不能证明运行期槽读取」判定。**

- `.text` 内直接 `call 0x5bda80` 的 `E8 rel32` 指令仍为 **12** 条；Capstone `detail=True` 对 12 条 5 字节指令逐条复核，均解码为 `call 0x5bda80`。
- 以保守函数边界（向前/向后找 `ret/int3` 边界）圈定 12 个宿主函数窗口后，窗口内对 `0x7e1950..0x7e19b0`（覆盖题面九表族基址 `0x7e195c/0x7e1964/0x7e1968/0x7e196c/0x7e1970/0x7e1974/0x7e1978/0x7e197c/0x7e1980` 及相邻范围）的指令操作数引用为 **0/12**。
- 12 个宿主函数窗口内对同长度负控范围 `0x7e2000..0x7e2060` 的引用同也为 **0/12**；全 `.text` 正控范围引用 11 条、负控范围引用 4 条，差值 7，说明扫描器能抓到该形态字面引用，而非全盘失效。
- 全 `.text` 确有 11 条对 `0x7e1950..0x7e19b0` 的引用，但全部落在 `0x40d010`、`0x40d030`、`0x40d050`、`0x40d1b2`、`0x40d1bc`、`0x40d295`、`0x40d29b`、`0x5bda4a`、`0x5bda68`、`0x5be0ad`、`0x5be0b4`，**均不在上述 12 个宿主函数窗口内**。因此不存在「宿主函数内既有九表族字面基址引用、又有 `call 0x5bda80`」的跨证据关联候选。
- 局限同 R293AT：本轮穷尽的是线性指令流中可见的字面 imm32/disp32/`lea`/`mov`/`push` 操作数引用；运行期经寄存器算术派生槽址的动态情形不能由本机静态语料排除，但没有正向静态证据支持它。

## 1. 问题与方法

### 1.1 待回答问题

12 条 `E8 rel32` 直接 call `0x5bda80` 分别位于哪些函数？每个宿主函数是否同时对九表族范围 `0x7e1950..0x7e19b0` 的任何字节有指令级引用？

### 1.2 输入与复算条件

| 项目 | 实测值 |
|---|---|
| 二进制 | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| exe sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| 反汇编语料 | `/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv` |
| TSV sha256 | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` |
| TSV 行数 | `1392706` |
| ImageBase | `0x400000` |
| PE 段 | `.text 0x401000..0x7e038d (VirtualSize 0x3df38d, SizeOfRawData 0x3e0000，尾部 0xc73 字节全零填充，raw 0x1000)`；`.rdata 0x7e1000..0x811074`；`.data 0x812000..0xb79be4`；`.rsrc 0xb7a000..0xb92128`；`.detour 0xb93000..0xb95718` |
| 脚本 | `_r293/r293aw/evidence_r293aw.py` |
| 脚本 sha256 | `ce974d1bcc86601a195bd27a37cafeb8ab38338e6b7459aaf8e6113ee7b8ae74` |
| 原始输出 | `_r293/r293aw/EVIDENCE_R293AW.raw.txt` |
| 原始输出 sha256 | `6ebed85f2619e59635fce31435d904860f3a4333b2201df0d2e1f8a6d2972705` |
| 原始输出行数 | `304` |
| 脚本运行耗时 | `32.251 s` |
| 运行方式 | `timeout 600 python3 _r293/r293aw/evidence_r293aw.py` |

### 1.3 方法

一次脚本运行内完成：

1. `pefile` 读取 PE 段表与 `.text` 虚拟范围；`hashlib` 计算 exe 与 TSV 的 sha256。
2. 流式逐行读取 `_r281_lead/insn.tsv`（`地址\t字节\t助记符\t操作数`），不在内存中保存全量反汇编对象；对 `.text` 范围内每条 5 字节 `E8 rel32`，按 `target = va + 5 + rel32` 计算目标，筛出目标等于 `0x5bda80` 的 12 条。
3. 仅对这 12 条 5 字节指令单独打开 Capstone `detail=True` 复核解码；**未对 `.text` 全段开 `detail=True`**。
4. 宿主边界：在 TSV 线性序列内从 call 向上找最近 `ret/int3`，跳过后继 `int3/nop` 作为入口；向下找最近 `ret/int3` 作为出口。若硬边界未命中则用 `jmp` 作后备。表中同时给出最近 prologue 字节候选（`55 89 e5`、`push ebx/esi/edi/ebp`）供复算时比对。
5. 引用扫描：第二遍流式 TSV，按操作数文本中的数值 token 判断 `0x7e1950..0x7e19b0`（正控范围）与 `0x7e2000..0x7e2060`（负控范围）命中，覆盖 imm32、disp32、`lea` 目标、`mov` 源/目标、`push` 立即数等可见操作数形态；同时统计 12 个宿主窗口内和全 `.text` 的命中。
6. 防 OOM：无后台任务、无全段 Capstone detail 常驻；全程前台脚本，结束后无孤儿进程需清理。

## 2. 一次取证原始输出摘要

以下为原始输出的关键摘要，完整 304 行见 `EVIDENCE_R293AW.raw.txt`：

```text
=== 12 E8 REL32 CALLS -> 0x5bda80 (TSV + capstone detail) ===
count 12
0x52c394 e8e7160900 detail: call 0x5bda80
0x52daf4 e887ff0800 detail: call 0x5bda80
0x560da9 e8d2cc0500 detail: call 0x5bda80
0x5610bf e8bcc90500 detail: call 0x5bda80
0x63a727 e85433f8ff detail: call 0x5bda80
0x63aa59 e82230f8ff detail: call 0x5bda80
0x63ac4e e82d2ef8ff detail: call 0x5bda80
0x653d6a e8119df6ff detail: call 0x5bda80
0x6856ff e87c83f3ff detail: call 0x5bda80
0x685e4f e82c7cf3ff detail: call 0x5bda80
0x6864d8 e8a375f3ff detail: call 0x5bda80
0x6865ee e88d74f3ff detail: call 0x5bda80

=== POSITIVE/CONTROL SUMMARY ===
host_s9_refs_sum 0
host_control_refs_sum 0
global_diff_s9_minus_control 7
elapsed_sec 32.251
END
```

全 `.text` 正控范围 11 条引用逐条如下（均不在 12 个宿主窗口内）：

```text
GREF 0x40d010 dd0550197e00 fld qword ptr [0x7e1950]
GREF 0x40d030 dd0550197e00 fld qword ptr [0x7e1950]
GREF 0x40d050 dd0550197e00 fld qword ptr [0x7e1950]
GREF 0x40d1b2 c705e8f7870064197e00 mov dword ptr [0x87f7e8], 0x7e1964
GREF 0x40d1bc c705004d88005c197e00 mov dword ptr [0x884d00], 0x7e195c
GREF 0x40d295 c70364197e00 mov dword ptr [ebx], 0x7e1964
GREF 0x40d29b c783185500005c197e00 mov dword ptr [ebx + 0x5518], 0x7e195c
GREF 0x5bda4a c70664197e00 mov dword ptr [esi], 0x7e1964
GREF 0x5bda68 c786185500005c197e00 mov dword ptr [esi + 0x5518], 0x7e195c
GREF 0x5be0ad c7450064197e00 mov dword ptr [ebp], 0x7e1964
GREF 0x5be0b4 c785185500005c197e00 mov dword ptr [ebp + 0x5518], 0x7e195c
```

## 3. 十二个宿主函数表

说明：`入口..出口` 为本轮保守推断窗口；`入口依据` 中 `backward ret/int3@X, next insn` 表示从 call 向上找到最近 `ret/int3` 后取其下一条指令为入口，`forward ret@Y` 表示向下找最近 `ret` 计 1 字节为出口。`前近 prologue / 后近 prologue` 是字节模式候选，不等同于确认入口。九表族引用与负控引用均按该窗口统计。

| # | call 地址 | 5 字节机器码 | 宿主窗口（入口..出口） | 入口依据 | 最近 prologue 候选（前 / 后） | 九表族引用数 | 九表族引用指令明细 | 负控引用数 |
|---:|---|---|---|---|---|---:|---|---:|
| 1 | `0x52c394` | `e8e7160900` | `0x52bb95..0x52c40a` | `backward ret/int3@0x52bb94, next insn`; 出口 `forward ret@0x52c409`; 入口 prologue 特征 `none` | `0x52c38e push_ebx` / `0x52c3d5 push_ebp` | 0 | 无 | 0 |
| 2 | `0x52daf4` | `e887ff0800` | `0x52d9a0..0x52e817` | `backward ret/int3@0x52d996, next insn`; 出口 `forward ret@0x52e816`; 入口前导 `pre=nop` | `0x52daee push_ebx` / `0x52db03 push_ebx` | 0 | 无 | 0 |
| 3 | `0x560da9` | `e8d2cc0500` | `0x560bf0..0x560dcf` | `backward ret/int3@0x560be6, next insn`; 出口 `forward ret@0x560dce`; 入口前导 `pre=nop` | `0x560da3 push_ebx` / `0x560db3 push_ebx` | 0 | 无 | 0 |
| 4 | `0x5610bf` | `e8bcc90500` | `0x560dcf..0x56117a` | `backward ret/int3@0x560dce, next insn`; 出口 `forward ret@0x561179`; 入口 prologue 特征 `none` | `0x5610b9 push_ebx` / `0x5610c9 push_ebx` | 0 | 无 | 0 |
| 5 | `0x63a727` | `e85433f8ff` | `0x63a5bc..0x63a758` | `backward ret/int3@0x63a5b9, next insn`; 出口 `forward ret@0x63a757`; 入口 prologue 特征 `none` | `0x63a721 push_edi` / `0x63a8ea push_ebx` | 0 | 无 | 0 |
| 6 | `0x63aa59` | `e82230f8ff` | `0x63a8fc..0x63aa7f` | `backward ret/int3@0x63a8f9, next insn`; 出口 `forward ret@0x63aa7e`; 入口 prologue 特征 `none` | `0x63aa53 push_edi` / `0x63ab6a push_ebx` | 0 | 无 | 0 |
| 7 | `0x63ac4e` | `e82d2ef8ff` | `0x63ac3d..0x63ac5a` | `backward ret/int3@0x63ac3a, next insn`; 出口 `forward ret@0x63ac59`; 入口 prologue 特征 `none` | `0x63ab95 push_edi` / `0x63ac73 push_ebx` | 0 | 无 | 0 |
| 8 | `0x653d6a` | `e8119df6ff` | `0x6539d0..0x653ee0` | `backward ret/int3@0x6539c0, next insn`; 出口 `forward ret@0x653edf`; 入口前导 `pre=nop` | `0x653d64 push_ebp` / `0x653ecb push_ebp` | 0 | 无 | 0 |
| 9 | `0x6856ff` | `e87c83f3ff` | `0x685670..0x685901` | `backward ret/int3@0x685663, next insn`; 出口 `forward ret@0x685900`; 入口前导 `pre=nop` | `0x6856b8 push_edi` / `0x685ce9 push_ebp` | 0 | 无 | 0 |
| 10 | `0x685e4f` | `e82c7cf3ff` | `0x685dc0..0x68604c` | `backward ret/int3@0x685dbd, next insn`; 出口 `forward ret@0x68604b`; 入口前导 `pre=nop` | `0x685e08 push_edi` / `0x686027 push_esi` | 0 | 无 | 0 |
| 11 | `0x6864d8` | `e8a375f3ff` | `0x6863e0..0x686566` | `backward ret/int3@0x6863d4, next insn`; 出口 `forward ret@0x686565`; 入口前导 `pre=nop` | `0x686449 push_esi` / `0x686575 push_ebx` | 0 | 无 | 0 |
| 12 | `0x6865ee` | `e88d74f3ff` | `0x686570..0x6866f8` | `backward ret/int3@0x686565, next insn`; 出口 `forward ret@0x6866f7`; 入口前导 `pre=nop` | `0x6865ed push_ebx` / `0x686648 push_edi` | 0 | 无 | 0 |

统计：宿主函数窗口内九表族引用 **0/12**；宿主函数窗口内负控引用 **0/12**；无任何一行「九表族引用指令明细」。

## 4. 正反控结果

| 范围 | 用途 | 全 `.text` 引用数 | 12 宿主窗口引用数 | 明细 |
|---|---|---:|---:|---|
| `0x7e1950..0x7e19b0` | 正控 / 题面九表族相邻范围 | 11 | 0 | 见第 2 节 `GREF` 11 行；四条集中于 `0x40d1xx..0x40d2xx` 初始化，四条写 `0x7e1964/0x7e195c` 于 `0x5bda4a/0x5bda68/0x5be0ad/0x5be0b4`，三条 `fld [0x7e1950]` |
| `0x7e2000..0x7e2060` | 负控 / 同长度相邻范围 | 4 | 0 | `0x410822`, `0x410975`, `0x4109cd`, `0x410c3d`，均为 `mov ..., 0x7e2000` |
| 差值 | 正控 - 负控 | 7 | 0 | 全段差值 7 说明扫描器对同形态字面引用有检出能力；宿主窗口差值 0 |

负控全段 4 条原始输出：

```text
GCREF 0x410822 c7450000207e00 mov dword ptr [ebp], 0x7e2000
GCREF 0x410975 c70600207e00 mov dword ptr [esi], 0x7e2000
GCREF 0x4109cd c70600207e00 mov dword ptr [esi], 0x7e2000
GCREF 0x410c3d c70600207e00 mov dword ptr [esi], 0x7e2000
```

## 5. 结论与边界

1. **同值巧合判定维持，未被推翻。** 12 个直接 `call 0x5bda80` 的宿主函数内，对九表族范围没有任何可用静态指令证据；因此没有「同一宿主内字面引用九表基址 + 直接调用同值函数」的跨证据关联候选。
2. 全段 11 条九表族字面引用与 12 条 call 宿主不相交；其中 `0x5bda4a/0x5bda68/0x5be0ad/0x5be0b4` 写 `0x7e1964/0x7e195c` 的指令位于 `0x5bda40` 和 `0x5be0ad` 附近的初始化代码，不是 12 个 call 宿主窗口。
3. 本结论只覆盖静态可见的字面引用与保守边界内的宿主窗口；不证明运行期不存在寄存器派生寻址，也不把 `0x5bda80` 的 12 条入边解释为通过 `0x7e19ac` 槽读取后的间接调用。
4. **所有数字与结论等待主会话规则 D 独立复算。**

## 6. 可复算路径

```bash
cd /home/t628/projects/ra2-campaign-forge
timeout 600 python3 _r293/r293aw/evidence_r293aw.py
# 本次已保存的完整输出：
#   _r293/r293aw/EVIDENCE_R293AW.raw.txt
```

复算时重点比对：12 条 call 地址与机器码、12 个 `s9_insn_refs 0` / `control_insn_refs 0`、`host_s9_refs_sum 0`、`host_control_refs_sum 0`、全段 `GREF` 11 行与 `GCREF` 4 行，以及上述三个 sha256。
