# R478 执行卡 B — 独立取证总结

**产物**：`_r478/cardB_forensic.py`（可独立重跑）、`_r478/cardB_evidence.txt`（脚本完整 stdout，361 行）。
**样本**：`ra2bench/gamemd.exe`，SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，大小 4,825,360 字节。全程静态，未启动 gamemd.exe；全段扫描只使用 `disasm_lite`，命中点单独 `detail=True`。

## 1. 导入表独立枚举（不预置 IAT VA）

手工遍历 KERNEL32.dll 的 Import Descriptor：OFT RVA `0x793150`，FT RVA `0x3E10D0`，共 **162** 项（pefile 交叉核对同为 162）。段表：`.text` VA `0x401000`/VSize `0x3DF38D`/Raw `0x1000`/RawSize `0x3E0000`；`.rdata` VA `0x7E1000`；`.data` VA `0x812000`；`.rsrc` VA `0xB7A000`；`.detour` VA `0xB93000`。ImageBase `0x400000`。

- GetCurrentThreadId：idx **64**，hint **0xFA**，OFT 项值 `0x794220`（IBN RVA），IBN 原始字节 `fa0047657443757272656e74546872656164496400`（`"GetCurrentThreadId\0"` + hint），OFT 项文件偏移 `0x497250`，FT 项文件偏移 `0x3E11D0`。
- 独立计算 IAT VA = `0x400000 + 0x3E10D0 + 64×4 = 0x7E11D0`；裸锚 = `ff15d0117e00`。与背景口径一致（MATCH=True）。
- 负控 idx63 `InterlockedDecrement`、idx65 `QueryPerformanceCounter` 名称不同；名称正控 `HeapFree` idx **107**，hint `0x19F`，IAT VA `0x7E127C`。

## 2. 裸锚原始字节搜索与正反控

全文件命中 **5** 处，全部在 `.text`：`0x411B3B`（off `0x11B3B`）、`0x4C90D0`（off `0xC90D0`）、`0x6BB9D2`（off `0x2BB9D2`）、`0x7D13C5`（off `0x3D13C5`）、`0x7D1450`（off `0x3D1450`）。

判别性反控全部为 0：末字节 01、末字节 02、deadbeef、`0xB730E9` 的 ff15 锚 —— **PASS**；HeapFree 裸锚正控命中 4 处 —— **PASS**。说明：`+1`/`+2` 字节后缀是真实锚的字面子串，原始搜索必然命中 5/7 次，脚本把它作为自洽性观测输出，而非误当作零命中反控。

## 3. 分块多起点 disasm_lite 扫描

`.text` 以 64KB（0x10000）为上限分块，并对 HLT `0x46F5A0` 与每个裸锚命中点前后加多起点重同步。共 111 个块，每块输出起点/终点/有效指令数/resync 次数（resync 全程 0）。lite 枚举的 ff15 目标 `0x7E11D0` 站点集合与裸锚集合**完全相等**（lite-only = raw-only = 空），与背景 5 处吻合。关键观察：单一 64KB 网格在 `0x4C9000` 起点处因切在指令中间而漏掉 `0x4C90D0`，加命中点重同步起点后覆盖完整 —— 这解释了为何必须多起点。

## 4. 全局 0xB730E8 交叉引用

全文件对 `e830b700`（0xB730E8 小端）的 4 字节字面量搜索只有 **2** 处，且均落在 `.text`，detail 解码后均为合法引用：

- `0x4C90D6: cmp eax, dword ptr [0xB730E8]`（`3b05e830b700`）— **读**
- `0x6BB9D8: mov dword ptr [0xB730E8], eax`（`a3e830b700`，moffs 形式）— **写**

**严格意义“单点写入 + 单点读取”缓存假设成立**：write-like 集合 `{0x6BB9D8}`，read-like 集合 `{0x4C90D6}`。由于全文件仅两处字面量，不存在其他位移/数据巧合需要排除；但静态证据无法排除通过寄存器计算地址间接写同一单元的可能。

## 5. 五站点 EAX 消费域与 H1/H2/H3 判定

| call VA | 紧随其后的 EAX 消费 | 函数边界（最近前置 ret） |
|---|---|---|
| `0x411B3B` | `push eax` → 传入 `0x4068E0` | `0x411AFF`（距 60B） |
| `0x4C90D0` | `cmp eax, [0xB730E8]` → `je` 分支 | `0x4C8FDB`（距 245B） |
| `0x6BB9D2` | `mov [0xB730E8], eax` | `0x6BB98E`（距 68B） |
| `0x7D13C5` | `or [esi+4],-1`；`mov [esi],eax` → `ret` | `0x7D1385`（距 64B） |
| `0x7D1450` | `or [esi+4],-1`；`mov [esi],eax` → `jmp` | `0x7D140A`（距 70B） |

- **H1（返回值缓存到 0xB730E8，单点写入）**：静态证据**充分支撑**（唯一写站点 `0x6BB9D8`）。
- **H2（cmp 读取该缓存，写/读配对）**：静态证据**充分支撑**（唯一读站点 `0x4C90D6`；两站点构成字面量层面的配对）。
- **H3（其余站点直接消费 EAX，不走全局缓存）**：静态证据**充分支撑**（`0x7D13C5`/`0x7D1450` 写入 `[esi]`，`0x411B3B` 把 EAX 作参数压栈）。

**需要 win-main 运行期才能定的部分**：实际线程 ID 数值、缓存跨线程一致性/是否为正确的每线程值、间接寻址是否也会改写 0xB730E8、以及各站点所属函数的完整控制流边界（静态仅给出最近 ret 距离）。静态反汇编本身不能证明动态单写者排他性。
