# R411 Card A · 五组静态结论机械核验结果与差异登记

## 判定：H2（禁止按原口径落账）

本轮按调度卡的一条命令原则，用 `_r411/carda/verify_for_factindex.py` 在现有二进制上复算五组数字。结果：**114、0、三处 `+0x14` 写、三处 `0x7207f0` call、唯一 `0x408560` call、指针一致性全部吻合**；唯独第 4 组的 `+0x18` 绝对写数 **不为 0，而是 1**。按卡片"任一关键数字不符则禁止按原口径落账，必须先登记差异"的纪律，结论为 H2，不生成可直接写入的 V659 事实项，只登记差异、提供已吻合部分的证据与订正建议。

## 基础哈希与 PE 节表（实测）

| 项 | 实测值 |
|---|---|
| `ra2bench/gamemd.exe` size / sha256 | 4825360 / `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| `ra2youli/gamemd.exe` size / sha256 | 4825360 / 同上（同一硬链接/镜像） |
| imagebase | `0x400000` |
| `.text` VA / raw / raw_size / virtual_size | `0x401000` / `0x1000` / `0x3e0000` / `0x3df38d` |
| `.text` sha256 | `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738` |
| `.data` VA / raw / raw_size | `0x812000` / `0x412000` / `0x6c000` |
| `0xa83d10 - .data VA` | `0x271d10` > raw `0x6c000` ⇒ 落 BSS，初值零 |

注：先前 R410 证据中的 `text_sha256=bf9d56ae...` 与本轮按整个 `.text` raw 区（0x3e0000）计算的 `c0368a17...` 不同；本轮所有结论均以本轮实测镜像为准。两处 exe 的 sha256 与 R410 一致。

## 五组逐条对比

| 组 | 卡片断言 | 本轮实测 | 结论 |
|---|---|---|---|
| 1 | `b9 10 3d a8 00` 命中 114；反控 `11 3d a8 00` 命中 0 | 114 / 0 | ✅ |
| 2 | `0x408610` 输出 `+0x14` 三写：`0x408798`、`0x4087b6`、`0x4087c3` | 三写完全吻合，字节均 `894314`；另有 `imul eax,edx` @0x40879e、`imul eax,ecx` @0x4087aa、`sar eax,2` @0x4087c0 | ✅ |
| 3 | 三处直接 E8 call：`0x4795cd`、`0x52c934`、`0x530d00`；前最后 ecx 写为 `mov ecx,0xa83d10` | 三处完全吻合；最后 ecx 写分别 `0x4795c8`、`0x52c92f`、`0x530cf4`；函数窗口内 `mov eax,[edi+0x24]` @0x720821、`mov eax,[edi+0x18]` @0x720830 | ✅ |
| 4 | `+0x18`/`+0x24` 静态无写；绝对写 0；lea/mov 非 ecx 加载 0；`rep stosd` 0 | `+0x24` 绝对写 0 ✅；`+0x18` 绝对写 **1** ❌：`0x4e7e77 891d283da800 mov dword ptr [0xa83d28], ebx` | ❌ |
| 5 | `0x408560` 唯一直接调用点 `0x7208ce` | 唯一命中 `0x7208ce`；`edx=[esp+0x10]`（RIFF data 字节数）、`ecx=[esp+0x18]`、`fstp dword ptr [edx+0x284]` | ✅ |

### 第 4 组差异细节（关键）

`0xa83d10 + 0x18 = 0xa83d28`。在 `.text` 线性对齐解码中：

```text
0x4e7e50 a1283da800 mov eax, dword ptr [0xa83d28]   ; 读 +0x18
0x4e7e56 33db       xor ebx, ebx                     ; ebx=0
0x4e7e62 3bc3       cmp eax, ebx
0x4e7e64 7417       je 0x4e7e7d                     ; 为 0 则跳过清零
0x4e7e66 381d313da800 cmp byte ptr [0xa83d31], bl
0x4e7e6c 740f       je 0x4e7e7d
0x4e7e6f e8c90c2e00 call 0x7c8b3d
0x4e7e77 891d283da800 mov dword ptr [0xa83d28], ebx ; 条件清零（写 0）
0x4e7e7d 881d313da800 mov byte ptr [0xa83d31], bl
0x4e7e83 891d2c3da800 mov dword ptr [0xa83d2c], ebx
0x4e7e8a c3         ret
```

这是对 `0xa83d28` 的**对齐、合法、直接绝对写**（`mov dword ptr [0xa83d28], ebx`，ebx=0，属条件清零）。穷举 `a3/a2/89 /r mod=00 rm=101/c7 05/c6 05` 全部绝对写编码，本镜像仅此 1 处；`+0x24` 无命中。`lea/mov` 非 ecx 加载 0、`rep stosd` 0 仍成立。

R410 原证据 `_r410/carda/evidence.json` 中 `absolute_access_precise.p18_0xa83d28.write_count=0`，但其 `raw_controls.target_disp32_raw.p18_0xa83d28=4` 表明原始字节中确有 4 处 disp32 指向该地址；原脚本只按 `a1` 读形式分类，未纳入 `89 1d` 写形式。这解释了"0 写"的来源：是口径遗漏，不是字节不存在。

## 正反控

- 正控：`b9 10 3d a8 00` = 114（卡片 114）；E8 目标 `0x7207f0` = 3；`0x408560` 直接 call = 1；FACT_INDEX 指针声明 sha256/字节数/行数与实测一致。
- 反控：`11 3d a8 00` = 0；E8 目标 `0x7207f1` = 0；错位 1 字节 `0x408561` 反汇编明显不同（实测为 `mov esi,[ecx+0x14]` 等，非 `push esi`）。
- 函数窗口哈希：`0x7207f0..0x720900` sha256=`79e261691a195c60418c729e872dd892f9979826e24786275e085b95b2f9ff0d`。

## FACT_INDEX 指针核对

| 项 | 实测 |
|---|---|
| 指针文件 | `lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md`，size 26864，sha256 `f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab`，38 行 |
| 声明版本 | `R17_R131_FACTINDEX_V657` |
| 声明 TSV | `lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv` |
| 声明 sha256 / 字节数 / 行数 | `54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef` / 571709 / 75 |
| 实测对应值 | 完全一致（sha 一致、字节数一致、行数 75、CR=0） |
| V658 是否存在 | 存在，`R17_R131_FACTINDEX_V658/FACT_INDEX.tsv` sha256 `55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac`，572925 字节，75 行；**未指针化** |

V658 已存在但未指针化；拟议下一版为 V659，但本卡因第 4 组差异**不建议按原口径生成 V659**。

## 登记差异与建议（供主会话决策）

1. **禁止原口径落账**：卡片第 4 组"`+0x18/+0x24` 绝对写 0"与实测不符；尤其"`+0x18` 静态无写"应改为"`+0x18` 静态存在 1 处条件清零写 `0x4e7e77`，其语义为将非活动项指针清零，并不等价于运行时首次填充数组基址"。`+0x24` 绝对写 0 仍成立。
2. **可保留的吻合结论**：114 个 `mov ecx,0xa83d10`；三处 `+0x14` 写与 imul/sar 链；三处 `0x7207f0` 直接调用；唯一 `0x408560` 调用点与 ms 换算链；V657 指针一致。
3. **建议的新事实文本（订正口径后才可写入）**：`R406–R410 五组数字中 114/3/3/1 与反控均可复算；0xa83d10+0x18 存在 1 处对齐绝对写（0x4e7e77 条件清零），+0x24 绝对写 0；因此"两字段静态无写"只在寄存器基址/成员调用窗口口径成立，绝对写口径须订正。`
4. **主会话动作**：先登记 H2 差异，不建 V659 指针；若接受订正文本，可新建 V659 并同步指针/门禁/LEDGER。本执行员未修改任何 `FACT_INDEX_CURRENT.md`、`R14_COMMON`、`LEAD_LOCK`、`LEDGER`、`STATUS_BOARD`、`BOARD_ARCHIVE` 文件。

## 产物

- `evidence.json`：本轮全部实测值（含逐条指令、call 点、write 点、指针哈希、V658 比较）。
- `verify_for_factindex.py`：一次性可复算脚本；只读二进制与台账，不启动 gamemd.exe。
- `commands.log`：实际运行命令与摘要。
- `facts.md`：本文件。
