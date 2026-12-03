# AUDIT_R293AV — 跨家族只读审计：R293AT / R293AU 数字独立复算

审计角色：deepseek 只读审计（非主力家族）。未运行 `gamemd.exe`，未做动态注入；不把 AT/AU 的 `insn.tsv` / `layout.json` / `evidence.json` / `RAW_STATS.txt` 当数据源，全部数字由本脚本从 `ra2bench/gamemd.exe` 独立重算。

## 0. 环境与可复算性

| 项目 | 值 |
|---|---|
| exe | `ra2bench/gamemd.exe` |
| exe sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| exe size | 4825360 |
| ImageBase | `0x400000` |
| .text VA / vsize / rawptr | `0x401000` / 4060045 / `0x1000` |
| .text sha256 | `bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e` |
| 段表 | .text `0x401000`+4060045；.rdata `0x7e1000`+196724；.data `0x812000`+3570660；.rsrc `0xb7a000`+98600；.detour `0xb93000`+10008 |
| 反汇编 | capstone 5.0.7；`.text` 单遍 `disasm_lite()`，指令数 1392592，skipdata 字节 65 |

复算命令（单条，一次产出全部数字与本报告）：

```bash
cd /home/t628/projects/ra2-campaign-forge \
  && timeout 600 python3 -u _r293/r293av/audit_recalc.py
```

防 OOM：`.text` 用 `disasm_lite()` 生成器单遍消费，不保留任何 detail 对象；指令地址存 `array('I')`（1392592 项 ≈ 5.3 MB）；`detail=True` 仅对 ≤40 个单点地址各解码 ≤15 字节。

## 1. 复算结论总表

| 项 | 断言 | 实测 | 结论 |
|---|---|---|---|
| AT1 | dword@0x7e19ac == 0x5bda80 | 0x5bda80 | **PASS** |
| AT2 | exactly 12 direct call/jmp -> 0x5bda80, all call rel32 | n=12 call=12 jmp=0 all_E8_rel32=True set_match_card=True | **PASS** |
| AT3 | 12 host blocks: 0 literal refs to the 9 table bases | block=0  +-0x100=0  +-0x200=0 | **PASS** |
| AT4 | file-wide 80 da 5b 00 count==1, only in .rdata | count=1 [('0x3e19ac', '.rdata', '0x7e19ac')] | **PASS** |
| AT5 | 0x7e19ac offset 0x48 outside 16-slot window 0x0..0x3c | offset=0x48 16-slot window last=0x7e19a0 (16*4=64); 0x48>0x3c=True | **PASS** |
| AU6 | exactly 4 imm32 writes of 0x7e1964 at the 4 named sites; 40D1B2 bytes c705e8f7870064197e00 | imm-op=4 ['0x40d1b2', '0x40d295', '0x5bda4a', '0x5be0ad'] ; mov[mem],imm=4 ['0x40d1b2', '0x40d295', '0x5bda4a', '0x5be0ad'] ; bytes_40D1B2=c705e8f7870064197e00 | **PASS** |
| AU7 | family imm32 writes 28 = nine 24 + 0x7E195C 4 | total=28 nine=24 aux=4 per_base=0x7e1964:4,0x7e6114:2,0x7ea6fc:4,0x7ed404:3,0x7edfb4:2,0x7eff54:2,0x7f0344:4,0x7f1094:1,0x7f3058:2,0x7e195c:4 | **PASS** |
| AU8 | 0x429331 mov edx,[0x87F7E8] in func 0x429270; 0x6933ac in func 0x693366; both funcs 0 family literal refs | blockA=0x429270..0x429359 blockB=0x693366..0x6933e3 ; A insn=8b15e8f78700 ; B 0x6933ac=b9e8f78700 ; family refs A(block)=0 B(block)=0 A(card)=0 B(card)=0 | **PASS** |
| AU9 | 3700 operand refs of 0x87F7E8; A=4, B=3; one-level E8 callers A=B=0 | total=3700 ; A(card)=4 B(card)=3 ; A(block)=4 B(block)=3 ; E8 callers A=0 B=0 ; jmp callers A=0 B=0 | **PASS** |
| AU10 | negative control 0x5BDB00: no bare bytes, no operand refs | operand_refs=0 bytes_VA=0 bytes_RVA=0 | **PASS** |

## 2. AT 组逐项

### AT1 — `0x7e19ac` 的 dword 值

按段表映射 `0x7e19ac` → file offset `0x3e19ac`（段 `.rdata`），读出 dword = **`0x5bda80`**。

### AT2 — `.text` 内直接 `call`/`jmp` `0x5bda80`

实测 **12** 条，全部为 `call rel32`（操作码 `E8`，指令长 5 字节）；`jmp` 入边 **0** 条。

| # | 地址 | 长度 | 字节 | 码 |
|---|---|---|---|---|
| 1 | `0x52c394` | 5 | `e8e7160900` | `call` rel32 |
| 2 | `0x52daf4` | 5 | `e887ff0800` | `call` rel32 |
| 3 | `0x560da9` | 5 | `e8d2cc0500` | `call` rel32 |
| 4 | `0x5610bf` | 5 | `e8bcc90500` | `call` rel32 |
| 5 | `0x63a727` | 5 | `e85433f8ff` | `call` rel32 |
| 6 | `0x63aa59` | 5 | `e82230f8ff` | `call` rel32 |
| 7 | `0x63ac4e` | 5 | `e82d2ef8ff` | `call` rel32 |
| 8 | `0x653d6a` | 5 | `e8119df6ff` | `call` rel32 |
| 9 | `0x6856ff` | 5 | `e87c83f3ff` | `call` rel32 |
| 10 | `0x685e4f` | 5 | `e82c7cf3ff` | `call` rel32 |
| 11 | `0x6864d8` | 5 | `e8a375f3ff` | `call` rel32 |
| 12 | `0x6865ee` | 5 | `e88d74f3ff` | `call` rel32 |

与卡面 12 个地址集合逐条一致：**True**。

### AT3 — 12 条入边宿主函数对九表基址的字面引用

九表基址：`0x7e1964`, `0x7e6114`, `0x7ea6fc`, `0x7ed404`, `0x7edfb4`, `0x7eff54`, `0x7f0344`, `0x7f1094`, `0x7f3058`。

宿主区域用「可达性块分割」独立界定：跨越终止符（`ret*`/`int3`/`jmp imm`）的前提是其后一条指令可达（jcc 目标 / call 目标 / 填充）；这样带提前退出 `ret` 或函数中段 `jmp` 的函数不会被切碎。另给 ±0x100 与 ±0x200 加宽窗口做敏感性检验。

| # | 调用地址 | 宿主块 | 块内 | ±0x100 | ±0x200 |
|---|---|---|---:|---:|---:|
| 1 | `0x52c394` | `0x52ba60..0x52cb4c` | 0 | 0 | 0 |
| 2 | `0x52daf4` | `0x52d9a0..0x52dd34` | 0 | 0 | 0 |
| 3 | `0x560da9` | `0x560bf0..0x561179` | 0 | 0 | 0 |
| 4 | `0x5610bf` | `0x560bf0..0x561179` | 0 | 0 | 0 |
| 5 | `0x63a727` | `0x63a5a0..0x63a8cf` | 0 | 0 | 0 |
| 6 | `0x63aa59` | `0x63a8e0..0x63aaaf` | 0 | 0 | 0 |
| 7 | `0x63ac4e` | `0x63ab60..0x63ac59` | 0 | 0 | 0 |
| 8 | `0x653d6a` | `0x6539d0..0x653ef7` | 0 | 0 | 0 |
| 9 | `0x6856ff` | `0x685670..0x685dbd` | 0 | 0 | 0 |
| 10 | `0x685e4f` | `0x685dc0..0x6863d4` | 0 | 0 | 0 |
| 11 | `0x6864d8` | `0x6863e0..0x686565` | 0 | 0 | 0 |
| 12 | `0x6865ee` | `0x686570..0x6866f7` | 0 | 0 | 0 |

合计：块内 **0** / ±0x100 **0** / ±0x200 **0**。即使把宿主区域两侧各放宽 0x200 字节仍为 0，结论不依赖函数边界口径。

### AT4 — 全文件 dword 字节序列 `80 da 5b 00`

`raw.find(struct.pack('<I',0x5bda80))` 全文件命中 **1** 处：

| file offset | VA | 段 |
|---|---|---|
| `0x3e19ac` | `0x7e19ac` | .rdata |

命中位置即 `0x7e19ac` 字段自身的数据位，不在 `.text` 指令流内。

### AT5 — 16 槽窗口与偏移 `0x48`

`0x7e1964 + 16*4 = 0x7e19a4`，故 16 槽窗口覆盖偏移 `0x0..0x3c`（末槽 `0x7e19a0`）；`0x7e19ac - 0x7e1964 = 0x48` 且 `0x48 > 0x3c`，该 dword 是窗口外第 3 个 dword（索引 18）。

附：`0x7e1964` 起 19 个 dword 的独立实测（供与 AT 槽表交叉核对）：

| 地址 | 偏移 | 值 | 值所在段 | call 入边 |
|---|---|---|---|---:|
| `0x7e1964` | `0x0` | `0x4f4240` | .text | 0 |
| `0x7e1968` | `0x4` | `0x40d230` | .text | 0 |
| `0x7e196c` | `0x8` | `0x40d240` | .text | 0 |
| `0x7e1970` | `0xc` | `0x5656d0` | .text | 0 |
| `0x7e1974` | `0x10` | `0x40d290` | .text | 0 |
| `0x7e1978` | `0x14` | `0x5bdf30` | .text | 1 |
| `0x7e197c` | `0x18` | `0x4f42b0` | .text | 0 |
| `0x7e1980` | `0x1c` | `0x5bdf50` | .text | 2 |
| `0x7e1984` | `0x20` | `0x40d270` | .text | 0 |
| `0x7e1988` | `0x24` | `0x4f4320` | .text | 4 |
| `0x7e198c` | `0x28` | `0x5bddc0` | .text | 0 |
| `0x7e1990` | `0x2c` | `0x4f43f0` | .text | 0 |
| `0x7e1994` | `0x30` | `0x4f4410` | .text | 10 |
| `0x7e1998` | `0x34` | `0x4f4450` | .text | 7 |
| `0x7e199c` | `0x38` | `0x4f42f0` | .text | 113 |
| `0x7e19a0` | `0x3c` | `0x4f4480` | .text | 26 |
| `0x7e19a4` | `0x40` | `0x6d0a20` | .text | 0 |
| `0x7e19a8` | `0x44` | `0x4f45b0` | .text | 0 |
| `0x7e19ac` | `0x48` | `0x5bda80` | .text | 12 |

## 3. AU 组逐项

### AU6 — 把 `0x7e1964` 作为 imm32 写入的指令

- 口径(a) `mov [mem], imm32`：**4** 条 → `0x40d1b2`, `0x40d295`, `0x5bda4a`, `0x5be0ad`
- 口径(b) 任一 imm 操作数 `== 0x7e1964`（detail 解码判定）：**4** 条 → `0x40d1b2`, `0x40d295`, `0x5bda4a`, `0x5be0ad`

- `0x40d1b2`：`c705e8f7870064197e00`，`mov dword ptr [0x87f7e8], 0x7e1964`
- `0x40d295`：`c70364197e00`，`mov dword ptr [ebx], 0x7e1964`
- `0x5bda4a`：`c70664197e00`，`mov dword ptr [esi], 0x7e1964`
- `0x5be0ad`：`c7450064197e00`，`mov dword ptr [ebp], 0x7e1964`

`0x40d1b2` 原始 10 字节 = `c705e8f7870064197e00`，期望 `c705e8f7870064197e00` → **True**。

### AU7 — 家族 imm32 写总计

实测 **28** 条 = 九表 **24** + `0x7e195c` **4**。

| 基址 | 本审计实测 | AU 声称 | 一致 |
|---|---:|---:|---|
| `0x7e1964` | 4 | 4 | 是 |
| `0x7e6114` | 2 | 2 | 是 |
| `0x7ea6fc` | 4 | 4 | 是 |
| `0x7ed404` | 3 | 3 | 是 |
| `0x7edfb4` | 2 | 2 | 是 |
| `0x7eff54` | 2 | 2 | 是 |
| `0x7f0344` | 4 | 4 | 是 |
| `0x7f1094` | 1 | 1 | 是 |
| `0x7f3058` | 2 | 2 | 是 |
| `0x7e195c` | 4 | 4 | 是 |

28 条逐条（指令文本由本脚本 detail 解码得到）：

| # | 地址 | 字节 | 指令 | 目标 |
|---|---|---|---|---|
| 1 | `0x40d1b2` | `c705e8f7870064197e00` | `mov dword ptr [0x87f7e8], 0x7e1964` | dword ptr [0x87f7e8] |
| 2 | `0x40d1bc` | `c705004d88005c197e00` | `mov dword ptr [0x884d00], 0x7e195c` | dword ptr [0x884d00] |
| 3 | `0x40d295` | `c70364197e00` | `mov dword ptr [ebx], 0x7e1964` | dword ptr [ebx] |
| 4 | `0x40d29b` | `c783185500005c197e00` | `mov dword ptr [ebx + 0x5518], 0x7e195c` | dword ptr [ebx + 0x5518] |
| 5 | `0x4a8830` | `c70614617e00` | `mov dword ptr [esi], 0x7e6114` | dword ptr [esi] |
| 6 | `0x4f4231` | `c700fca67e00` | `mov dword ptr [eax], 0x7ea6fc` | dword ptr [eax] |
| 7 | `0x4f4c09` | `c706fca67e00` | `mov dword ptr [esi], 0x7ea6fc` | dword ptr [esi] |
| 8 | `0x56516d` | `c70604d47e00` | `mov dword ptr [esi], 0x7ed404` | dword ptr [esi] |
| 9 | `0x5651a0` | `c706fca67e00` | `mov dword ptr [esi], 0x7ea6fc` | dword ptr [esi] |
| 10 | `0x565266` | `c70604d47e00` | `mov dword ptr [esi], 0x7ed404` | dword ptr [esi] |
| 11 | `0x5652c5` | `c70604d47e00` | `mov dword ptr [esi], 0x7ed404` | dword ptr [esi] |
| 12 | `0x565463` | `c706fca67e00` | `mov dword ptr [esi], 0x7ea6fc` | dword ptr [esi] |
| 13 | `0x5bda4a` | `c70664197e00` | `mov dword ptr [esi], 0x7e1964` | dword ptr [esi] |
| 14 | `0x5bda68` | `c786185500005c197e00` | `mov dword ptr [esi + 0x5518], 0x7e195c` | dword ptr [esi + 0x5518] |
| 15 | `0x5be0ad` | `c7450064197e00` | `mov dword ptr [ebp], 0x7e1964` | dword ptr [ebp] |
| 16 | `0x5be0b4` | `c785185500005c197e00` | `mov dword ptr [ebp + 0x5518], 0x7e195c` | dword ptr [ebp + 0x5518] |
| 17 | `0x5be9c7` | `c706b4df7e00` | `mov dword ptr [esi], 0x7edfb4` | dword ptr [esi] |
| 18 | `0x63f71c` | `c70654ff7e00` | `mov dword ptr [esi], 0x7eff54` | dword ptr [esi] |
| 19 | `0x652b45` | `c70644037f00` | `mov dword ptr [esi], 0x7f0344` | dword ptr [esi] |
| 20 | `0x652c0c` | `c70744037f00` | `mov dword ptr [edi], 0x7f0344` | dword ptr [edi] |
| 21 | `0x6587ac` | `c70744037f00` | `mov dword ptr [edi], 0x7f0344` | dword ptr [edi] |
| 22 | `0x6922c5` | `c70694107f00` | `mov dword ptr [esi], 0x7f1094` | dword ptr [esi] |
| 23 | `0x6a4edf` | `c70758307f00` | `mov dword ptr [edi], 0x7f3058` | dword ptr [edi] |
| 24 | `0x6a4f78` | `c70744037f00` | `mov dword ptr [edi], 0x7f0344` | dword ptr [edi] |
| 25 | `0x6a4f9a` | `c70754ff7e00` | `mov dword ptr [edi], 0x7eff54` | dword ptr [edi] |
| 26 | `0x6a4fe1` | `c70758307f00` | `mov dword ptr [edi], 0x7f3058` | dword ptr [edi] |
| 27 | `0x6ac861` | `c70614617e00` | `mov dword ptr [esi], 0x7e6114` | dword ptr [esi] |
| 28 | `0x6cfe86` | `c706b4df7e00` | `mov dword ptr [esi], 0x7edfb4` | dword ptr [esi] |

### AU8 — `0x87f7e8` 两处间接调用的宿主函数

| 项 | 卡面/AU | 本审计实测 |
|---|---|---|
| A 函数块 | `0x429270..0x429359` | `0x429270..0x429359` |
| B 函数块 | `0x693366..0x6933df` | `0x693366..0x6933e3` |
| `0x429331` | `mov edx,[0x87f7e8]` | `8b15e8f78700` / `mov edx, dword ptr [0x87f7e8]` |
| `0x42933e` | `call [edx]` | `ff12` / `call dword ptr [edx]` |
| `0x6933a4` | `mov edx,[0x87f7e8]` | `8b15e8f78700` / `mov edx, dword ptr [0x87f7e8]` |
| `0x6933ac` | `mov ecx,0x87f7e8` | `b9e8f78700` / `mov ecx, 0x87f7e8` |
| `0x6933b1` | `call [edx+0x48]` | `ff5248` / `call dword ptr [edx + 0x48]` |

两函数内九表族字面引用：A **0**、B **0**（块口径与卡面区间口径均为 0）。

### AU9 — 3700 条 `0x87f7e8` 操作数引用分解

全 `.text` 操作数文本含 `0x87f7e8` 的指令实测 **3700** 条。

| 统计口径 | 函数 A | 函数 B |
|---|---:|---:|
| 卡面给定区间 `0x429270..0x429359` / `0x693366..0x6933df` | **4** | **3** |
| 本审计可达性块 `0x429270..0x429359` / `0x693366..0x6933e3` | **4** | **3** |

- A（卡面区间）明细：`0x42931c`, `0x429331`, `0x429339`, `0x429346`
- B（卡面区间）明细：`0x6933a4`, `0x6933ac`, `0x6933c0`
- 一层直接 `E8` 调用者：A（`0x429270`）= **0**，B（`0x693366`）= **0**；一层无条件 `jmp` 入边：A=0，B=0

### AU10 — 反控 `0x5bdb00`

操作数引用 **0** 条；裸字节 VA 形式 `00 db 5b 00` **0** 处；RVA 形式 `00 db 1b 00` **0** 处。

## 4. 正控（证明本脚本不会空转）

| 控制 | 期望 | 实测 | 结果 |
|---|---|---|---|
| `0x7e1964` 操作数引用 | 4（已知 4 个写点） | 4 | PASS |
| `0x7e1964` 裸字节锚点 `64 19 7e 00` | 非 0 | 4 | PASS |
| `0x87f7e8` 操作数引用 | 3700 | 3700 | PASS |
| `0x5bda80` 操作数引用 | 12（全为直接 call 目标） | 12 | PASS |
| 家族基址操作数引用 | 28（全为 imm 写） | 28 | PASS |

## 5. 审计判定

- 10 项断言：**PASS 10 / REFUTED 0**。
- 无 REFUTED：10 项断言由本脚本独立复算全部成立。

## 6. 口径与边界说明

1. 函数边界为本审计独立实现（可达性块分割），与 AT 的 TSV 反向扫描启发式、AU 的「最近前驱 ret」启发式均不同；AT3 用 ±0x200 加宽窗口验证结论不依赖该口径；AU8/AU9 同时给出卡面区间与块口径两组数字，二者一致。
2. AT3 的宿主区间与 AT 报告所列长度不同（例如第 1 条本审计为 `0x52ba60..0x52cb4c`，AT 为 `0x52c2c2..0x52c409`；第 3/4 条本审计并为同一块 `0x560bf0..0x561179`）。区间更宽，仍为 0 条字面引用，因此「0」这个数值比 AT 的区间更保守。
3. AU8 卡面写 B 函数结束于 `0x6933df`，本审计实测 B 块末尾为 `0x6933e3`（`0x6933df` 处是 `pop ebx`，其后还有 `add esp,0x1c` 与 `ret 0x10`）。该 4 字节差异不改变断言数值：B 内最后一条 `0x87f7e8` 引用是 `0x6933c0`，两种区间都包含。
4. AU6 的「imm32 写入」给出两种口径：(a) `mov [mem], imm32`；(b) 任一 imm 操作数等于 `0x7e1964`。两者均为 4 条且地址集合相同。
5. 本审计仅覆盖静态字面可观测事实。运行期寄存器派生地址与间接调用实际目标不在证明范围。
6. 本子代理仅写 `_r293/r293av/` 下 `audit_recalc.py`、`AUDIT_R293AV.md`、`run.log`；未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。

## 7. 可复算的最小命令

纯 `struct`（无 pefile/capstone 依赖），独立复核全部纯字节类断言（AT1/AT2/AT4/AT5/AU6/AU10）：

```bash
cd /home/t628/projects/ra2-campaign-forge && python3 - <<'PY'
import struct
d = open('ra2bench/gamemd.exe','rb').read()
# 实测：本二进制 .text/.rdata/.data 的 VirtualAddress == PointerToRawData，
# 故对这三个段 off(va) = va - ImageBase。.rsrc/.detour 不满足该恒等，本命令不涉及。
o = lambda va: va - 0x400000
print('AT1 ', hex(struct.unpack_from('<I', d, o(0x7e19ac))[0]))
print('AT4 ', d.count(struct.pack('<I', 0x5bda80)))
print('AT5 ', hex(0x7e19ac - 0x7e1964), 16 * 4)
print('AU6b', d.count(struct.pack('<I', 0x7e1964)))
print('AU6x', d[o(0x40d1b2):o(0x40d1b2) + 10].hex())
print('AU10', d.count(struct.pack('<I', 0x5bdb00)),
      d.count(struct.pack('<I', 0x5bdb00 - 0x400000)))
for a in [0x52c394, 0x52daf4, 0x560da9, 0x5610bf, 0x63a727, 0x63aa59,
          0x63ac4e, 0x653d6a, 0x6856ff, 0x685e4f, 0x6864d8, 0x6865ee]:
    i = o(a); rel = struct.unpack_from('<i', d, i + 1)[0]
    print('AT2 ', hex(a), hex(d[i]), '->', hex(a + 5 + rel))
PY
```

本机实测输出：

```text
AT1  0x5bda80
AT4  1
AT5  0x48 64
AU6b 4
AU6x c705e8f7870064197e00
AU10 0 0
AT2  0x52c394 0xe8 -> 0x5bda80  （其余 11 条同样 -> 0x5bda80）
```

AT3 / AU7 / AU8 / AU9 的计数需要操作数级判定，由 `audit_recalc.py` 一次跑完（本机 36 s 量级）。

AUDIT_DONE

