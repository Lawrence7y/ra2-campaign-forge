# R300-AUD · 跨家族只读复核报告

- 角色：auditor（家族 = deepseek，provider = magpie-anthropic，model = work/cn:deepseek-v4.1-flash）
- 输入（只读）：`ra2bench/gamemd.exe`、`_r281_lead/insn.tsv`、`out/reverse/symbols.json`
- 复算脚本：`_r300/audit/recompute_v1_v8.py`（自包含，一次跑完 V1–V8）
- 原始输出：`_r300/audit/recompute_out.txt`
- 约束遵守：未执行 `gamemd.exe`；未派发子代理；未改动 `_r300/audit/` 之外任何文件；Capstone 全部 `detail=False` 且只跑有界窗口；无残留进程。

## 复算方法（两条互相独立的方法，交叉验证）

| 方法 | 说明 | 用途 |
|---|---|---|
| A · TSV 索引 | 把 1392706 行 TSV 的 `(addr, bytelen)` 压进两个 `array('I')`，用 `bisect` 做「某 VA 落在哪条指令内」的归属判定 | 判别操作数是否属于某指令、判指令起点 |
| B · 原始字节扫描 | 直接在 PE 各段的原始字节里搜 `E8`+rel32、搜 4 字节地址小端串，再用方法 A 校验落点是否为**指令起点** | 不依赖任何反汇编器的 E8 调用者枚举、全局引用枚举 |

**方法论警告（新增，非卡片内容）**：从 `.text` 起始做朴素线性扫描会在 `0x46f59d` 处失步（155215 条后停止，`.text` 实到 `0x7e038d`，`DESYNC=True`，该处字节 `8d4900 c5e4460004e6460043e74600c9`）。因此本复核**全程不做整段线性反汇编**，只在已知指令起点处做有界窗口反汇编，其余靠方法 B。任何声称「全 .text 线性反汇编」的产物都不可信。

---

## V1 · 输入身份 — PASS

| 项 | 卡片声称 | 实测 | 判定 |
|---|---|---|---|
| EXE sha256 | `73201cc0…f67476` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | PASS |
| TSV sha256 | `3677ef4c…555bd6e` | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` | PASS |
| TSV 行数 | 1392706 | 1392706（流式计数 + 索引行数一致，末行有换行） | PASS |
| symbols sha256 | `4446f4f6…fff73688` | `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688` | PASS |
| PE ImageBase | 0x400000 | 0x400000（`SizeOfImage=0x796000`，Machine=0x14c，文件 4825360 B） | PASS |

关键点：`sha256sum _r281_lead/insn.tsv` 为 `3677ef4c…`；**同目录 `_r281/insn2.tsv` 为 1394186 行、sha256 `a1ad6137…`，不是本次口径**，任何用 `insn2.tsv` 的数字都不可比。

段表（VA 空间）：`.text 0x401000..0x7e038d`、`.rdata 0x7e1000..0x811074`、`.data 0x812000..0xb79be4`、`.rsrc 0xb7a000..0xb92128`、`.detour 0xb93000..0xb95718`。

---

## V2 · 直接 E8 调用者计数 — PASS（8/8）

方法 B（原始字节扫描 + 指令起点校验）与方法 A（TSV）结论一致：

| 目标 | 期望 | 实测 | 判定 | 调用点 |
|---|---|---|---|---|
| 0x7cf6b1 | 1 | 1 | PASS | 0x7cd868 |
| 0x7cf6ed | 0 | 0 | PASS | — |
| 0x7cf762 | 0 | 0 | PASS | — |
| 0x7cf768 | 0 | 0 | PASS | — |
| 0x7cf77f | 1 | 1 | PASS | 0x7cf6d1 |
| 0x7cf7bd | 3 | 3 | PASS | 0x7c93f9, 0x7d0f88, 0x7d108a |
| 0x7cf7e8 | 3 | 3 | PASS | **0x7c9406, 0x7d0fd8, 0x7d101c** |
| 0x7cf7be（假） | 0 | 0 | PASS | — |

`0x7cf7e8` 的三个调用者与卡片完全一致，调用点字节已核：`0x7c9406 e8dd630000`、`0x7d0fd8 e80be8ffff`、`0x7d101c e8c7e7ffff`。

补充（卡片未声称，供下游参考）：`0x7cf7bd` 的调用者（0x7c93f9/0x7d0f88/0x7d108a）与 `0x7cf7e8` 的调用者（0x7c9406/0x7d0fd8/0x7d101c）**成对出现，各相距 0xd**——即每处都是「先 `call 0x7cf7bd` 查找，再 `call 0x7cf7e8` 释放」。

---

## V3 · 全局引用计数 — PASS（7/7）

7 个全局的原始字节出现次数与卡片**逐个相等**，且每次出现都落在某条 TSV 指令内部（`orphans` 全为空，说明无地址错位/无数据段常量误计）：

| 全局 | 期望 | 实测 | 判定 |
|---|---|---|---|
| 0xb78b8c | 4 | 4 | PASS |
| 0xb78b90 | 21 | 21 | PASS |
| 0x87c584 | 5 | 5 | PASS |
| 0xb78b84 | 3 | 3 | PASS |
| 0xb78b94 | 16 | 16 | PASS |
| 0xb78b98 | 13 | 13 | PASS |
| 0xb78b9c | 17 | 17 | PASS |

### V3 指定站点（读/写方向全部正确）

`0xb78b8c`（4 处，全在 `0x7cf7e8` / `0x7cfb13` 一线）：
- `0x7cf7ac` 写：`a38c8bb700` = `mov dword ptr [0xb78b8c], eax` ✓
- `0x7cfaf8` 写：`890d8c8bb700` = `mov dword ptr [0xb78b8c], ecx` ✓
- `0x7cfc08` 写：`891d8c8bb700` = `mov dword ptr [0xb78b8c], ebx` ✓
- `0x7cfb63` 读：`a18c8bb700` = `mov eax, dword ptr [0xb78b8c]` ✓

`0xb78b90`（21 处）中卡片指定的 4 处：
- `0x7cf79c` 写：`8325908bb70000` = `and dword ptr [0xb78b90], 0` ✓
- `0x7cfb03` 写：`a3908bb700` = `mov dword ptr [0xb78b90], eax` ✓
- `0x7cfae7` 读：`3b05908bb700` = `cmp eax, dword ptr [0xb78b90]` ✓
- `0x7cfdf5` 读：`3b1d908bb700` = `cmp ebx, dword ptr [0xb78b90]` ✓

`0xb78b9c` 的 17 处中 15 处是 `push dword ptr [0xb78b9c]`（堆句柄入参），仅 `0x7cf6ca` 一处为写（`a39c8bb700`），与「`0x7cf6b1` 用 `HeapCreate` 初始化堆句柄」自洽。

---

## V4 · 函数边界 0x7cf7e8 / 0x7cfb12 / 0x7cfb13 — **REFUTED**（字节事实全对，归因结论错）

### 通过的子claims（4 条中 3 条）

- `0x7cfb11 = c9`（`leave`）、`0x7cfb12 = c3`（`ret`）、`0x7cfb13 = 55` / `0x7cfb14 = 8bec`（`push ebp; mov ebp,esp`）→ 卡片字节描述正确 ✓
- TSV 中 `0x7cf7e8..0x7cfb12` 共 **264 行**，地址跨度 `0x32a`、字节总和 `0x32b`（末条 `ret` 占 1 字节），逐条**首尾相接 `contiguous=True`**，尾部恰好结束于 `0x7cfb13`；`0x7cfb12` 之后的下一行正是 `0x7cfb13` ✓
- 该区间内 `ret` 只出现在 **`0x7cfb12` 一处**（无中途函数边界）✓
- `0x7cfaf8` / `0x7cfb03` / `0x7cfb08` 三处**确实在 `0x7cf7e8..0x7cfb12` 之内**，且都是独立指令起点：`0x7cfaf8`（6 B，`mov [0xb78b8c],ecx`）、`0x7cfb03`（5 B，`mov [0xb78b90],eax`）、`0x7cfb08`（6 B，`mov [0xb78b88],esi`）✓
- `0x7cfb13` 是真函数入口：标准 prologue `55 8bec 83ec14`，且有 3 个 E8 调用者 `0x7c9484 / 0x7d0fb6 / 0x7d33ab` ✓

### 被推翻的子claim

> 卡片原文：「…so the writes to 0xb78b8c and 0xb78b90 at 0x7cfaf8 and 0x7cfb03 **belong to the same lifecycle function as the 0x7cf77f init writes**.」

**错误。`0x7cf77f` 的初始化写与 `0x7cfaf8`/`0x7cfb03` 的写不在同一个函数里。**

逐函数界定（每个入口做有界前向扫描并**收集全部 `ret`**，均为已知指令起点；`0x7cf77f` 有早退/正常两个出口）：

| 函数入口 | prologue 字节 | 首个 `ret` | 函数体跨度 | 指令数 | 角色 |
|---|---|---|---|---|---|
| 0x7cf6b1 | `33c0` | 0x7cf6e8 | 0x37 | 17 | HeapCreate + 调 init |
| 0x7cf6ed | `5333` | 0x7cf761 | 0x74 | 38 | 全表清理 |
| 0x7cf762 | `a184` | 0x7cf767 | 0x5 | 2 | bound getter |
| 0x7cf768 | `8b44` | 0x7cf775 | 0xd | 5 | bound setter |
| **0x7cf77f** | `6840` | **0x7cf79b(早退) / 0x7cf7bc(正常)** | **0x3d** | **15** | **表初始化** |
| **0x7cf7bd** | `a194` | **0x7cf7e7** | **0x2a** | **14** | **按地址查表（中间函数）** |
| **0x7cf7e8** | `558b` | **0x7cfb12** | **0x32a** | **264** | **释放单表项** |
| **0x7cfb13** | `558b` | **0x7cfe1b** | **0x308** | **275** | **扩容/插入** |
| 0x7cfe1c | `a194` | 0x7cfecc | 0xb0 | 53 | 二次拆除 |

各函数精确字节数（由 TSV 逐行字节长度求和，`ends_at` = 末条指令末端）：

| 函数 | 地址范围 | 指令数 | 字节数 | 地址跨度 | 结束于 |
|---|---|---|---|---|---|
| init (`0x7cf77f`) | 0x7cf77f..0x7cf7bc | 15 | 62 (0x3e) | 0x3d | 0x7cf7bd ✓ |
| lookup (`0x7cf7bd`) | 0x7cf7bd..0x7cf7e7 | 14 | 43 (0x2b) | 0x2a | 0x7cf7e8 ✓ |
| free (`0x7cf7e8`) | 0x7cf7e8..0x7cfb12 | 264 | 811 (0x32b) | 0x32a | 0x7cfb13 ✓ |
| grow (`0x7cfb13`) | 0x7cfb13..0x7cfe1b | 275 | 777 (0x309) | 0x308 | 0x7cfe1c ✓ |

四个函数首尾严格相接（`ends_at` 恰为下一函数入口），无空洞、无重叠。

实际归属：

```
0xb78b8c:  0x7cf7ac -> fn 0x7cf77f..0x7cf7bc   (init)
           0x7cfaf8 -> fn 0x7cf7e8..0x7cfb12   (free-one)
           0x7cfb63 -> fn 0x7cfb13..0x7cfe1b   (grow/insert)
           0x7cfc08 -> fn 0x7cfb13..0x7cfe1b   (grow/insert)
0xb78b90:  0x7cf79c -> fn 0x7cf77f..0x7cf7bc   (init)
           0x7cfb03 -> fn 0x7cf7e8..0x7cfb12   (free-one)
           0x7cfae7 -> fn 0x7cf7e8..0x7cfb12   (free-one)
           0x7cfdf5 -> fn 0x7cfb13..0x7cfe1b   (grow/insert)
```

`0x7cf77f` 的完整函数体（15 条指令 / 62 字节 / 地址跨度 0x3d，`0x7cf7bc = c3` 收尾）：

```
0x7cf77f  6840010000            push 0x140              ; HeapAlloc 大小
0x7cf784  6a00                  push 0
0x7cf786  ff359c8bb700          push [0xb78b9c]         ; 堆句柄
0x7cf78c  ff1578127e00          call [0x7e1278]         ; HeapAlloc
0x7cf792  85c0                  test eax, eax
0x7cf794  a3988bb700            mov  [0xb78b98], eax    ; 表基址
0x7cf799  7501                  jne  0x7cf79c
0x7cf79b  c3                    ret                     ; 失败早退
0x7cf79c  8325908bb70000        and  [0xb78b90], 0      ; 尾指针归零
0x7cf7a3  8325948bb70000        and  [0xb78b94], 0      ; 计数归零
0x7cf7aa  6a01                  push 1
0x7cf7ac  a38c8bb700            mov  [0xb78b8c], eax    ; 前沿指针
0x7cf7b1  c705848bb70010000000  mov  [0xb78b84], 0x10   ; 容量
0x7cf7bb  58                    pop  eax
0x7cf7bc  c3                    ret
```

即：**`0x7cf77f` 与 `0x7cf7e8` 是两个不同函数，中间还隔着 `0x7cf7bd..0x7cf7e7`（43 字节，按地址查表）。**

### 修正后的正确表述

- 正确的部分：`0x7cfaf8`/`0x7cfb03` 的写与 `0x7cfb08` 同在**一个**函数 `0x7cf7e8..0x7cfb12` 内（三者互为同一函数成员）。
- 错误的部分：它们与 `0x7cf77f` 的 init 写**不同函数**。
- 可以保留的结论只在「**同一生命周期状态**（同一组全局游标 + 同一张表）」这个层面成立 —— 这由 V3 的读写集合与 V5/V6/V7 的结构证据支撑，但**不能**说成「同一个 lifecycle 函数」。

### REFUTED 项的复算最小命令

单条命令，一次输出全部证据（每函数首个 `ret` + 是否残存后续 `ret`，用于识破早退陷阱）：

```bash
python3 -c "
import pefile; from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe'); IB=pe.OPTIONAL_HEADER.ImageBase
D=open('ra2bench/gamemd.exe','rb').read(); md=Cs(CS_ARCH_X86,CS_MODE_32)
def sweep(e,n):
    o=pe.get_offset_from_rva(e-IB); rets=[]; cnt=0; last=e
    for i in md.disasm(D[o:o+n],e):
        cnt+=1; last=i.address
        if i.mnemonic.startswith('ret'): rets.append(i.address)
    return rets,cnt,last
for e,n in ((0x7cf77f,0x40),(0x7cf7bd,0x2b),(0x7cf7e8,0x32b),(0x7cfb13,0x309)):
    r,c,l=sweep(e,n)
    print('entry %s span_end=0x%x insns=%d rets=%s'%(hex(e),l,c,[hex(x) for x in r]))
"
```

实测输出（本机复核，可逐字比对）：

```
entry 0x7cf77f span_end=0x7cf7bc insns=15  rets=['0x7cf79b', '0x7cf7bc']
entry 0x7cf7bd span_end=0x7cf7e7 insns=14  rets=['0x7cf7e7']
entry 0x7cf7e8 span_end=0x7cfb12 insns=264 rets=['0x7cfb12']
entry 0x7cfb13 span_end=0x7cfe1b insns=275 rets=['0x7cfe1b']
```

**关键**：`0x7cf77f` 有**两个** `ret` —— `0x7cf79b`（`0x7cf799 jne` 早退，HeapAlloc 失败路径）与 `0x7cf7bc`（正常出口）。所以 `0x7cf77f` 的**真实函数体为 `0x7cf77f..0x7cf7bc`（15 条指令，62 字节，地址跨度 0x3d）**，而 `0x7cf7bd` 紧接着是另一个函数入口。

> 方法论陷阱（本卡复核中亲自踩到并已纠正）：若用「窗口内第一条 `ret` 即为函数尾」的粗暴启发式、且窗口只给 0x20 字节，或把「窗口耗尽」误当作「找到 ret」，就会得到 `0x7cf79b` 甚至 `0x7cf865`（后者是 `0x7cf865 752b jne` 的地址，纯粹是窗口用完的哨兵值，**不是 ret**，TSV 也记为 `7cf865 752b jne 0x7cf892`）。任何结论必须区分「找到 ret」与「窗口耗尽」。

另一条独立判据（不依赖 ret 启发式，最稳）：**函数入口 = 有 `E8` 调用者的地址**。实测 `0x7cf77f` 有 1 个调用者 `0x7cf6d1`、`0x7cf7bd` 有 3 个（`0x7c93f9/0x7d0f88/0x7d108a`）、`0x7cf7e8` 有 3 个（`0x7c9406/0x7d0fd8/0x7d101c`）、`0x7cfb13` 有 3 个（`0x7c9484/0x7d0fb6/0x7d33ab`）—— 四者互相独立、彼此之间无重叠函数体，V4 的 REFUTED 结论在此判据下同样成立。

### 顺带发现的执行者产物错误（只读观察，非卡片内容）

`_r300/cardA_lifecycle/SUMMARY_A.md:22-23,40` 把 `0x7cfb63`、`0x7cfc08`、`0x7cfdf5` 三个站点归到函数 `0x7cf7e8`。实测这三处**全部在 `0x7cfb13..0x7cfe1b` 之内，不在 `0x7cf7e8`**（后者止于 `0x7cfb12`）。`_r300/EVIDENCE_R300_STATIC.md:23` 同样把 `0x7cfb63`/`0x7cfc08` 记为「在释放体 0x7cf7e8」、把 `0x7cfdf5`、`0x7cfe08` 记为「在 0x7cf7e8」。该类归属错误不影响 V3 的计数（7 个数字全对），但会误导「单一函数完成 init+free」的结论。

**一条需要下游注意的细节（不构成 REFUTED）**：`0x7cfb00` 也是函数内部的**第二汇聚点**——`0x7cfafe eb03` = `jmp 0x7cfb03` 跳过 `0x7cfb00`，而 `0x7cfa1b je 0x7cfb00` 与 `0x7cfa92 jne 0x7cfb00` 会跳进来。所以 `0x7cfaf8`（写 count/base 指针）只在「表项已释放」路径上执行；`0x7cfb03`（写 `0xb78b90`）是两条路径的共同出口。`0x7cfb00` 不是函数入口（前面无 prologue、后面无独立 `ret`）。

---

## V5 · 0x87c584 是独立索引上界 0x3f8（1016），非 0x10 容量 — PASS

卡片给出的 27 字节字面量与 PE 实际**逐字节完全相同**：

```
card : a184c58700 c3 8b442404 3df8030000 7603 33c0 c3 6a01 a384c58700
PE   : a184c58700c38b4424043df8030000760333c0c36a01a384c58700   identical=True
```

反汇编还原（getter 在 `0x7cf762`，setter 在 `0x7cf768`）：

```
0x7cf762  a184c58700      mov  eax, [0x87c584]      ; getter
0x7cf767  c3              ret
0x7cf768  8b442404        mov  eax, [esp+4]         ; setter(arg)
0x7cf76c  3df8030000      cmp  eax, 0x3f8           ; 上界 1016
0x7cf771  7603            jbe  0x7cf776
0x7cf773  33c0            xor  eax, eax             ; 越界 -> 返回 0
0x7cf775  c3              ret
0x7cf776  6a01            push 1
0x7cf778  a384c58700      mov  [0x87c584], eax      ; 提交
0x7cf77d  58              pop  eax                  ; 返回 1
0x7cf77e  c3              ret
```

- 文件内静态初值 `0x87c584 = f8030000`（= 1016，`.data` **file-backed**），与 setter 上界同值，自洽。
- 三个 `cmp reg,[0x87c584]` 站点全部核到：`0x7c9473 3b3584c58700`(cmp esi)、`0x7d0f9a 3b3584c58700`(cmp esi)、`0x7d339b 3b1d84c58700`(cmp ebx)。
- `0x7cfb13` 函数确实最先读 `0xb78b94` 与 `0xb78b98`：`0x7cfb19 a1948bb700`、`0x7cfb1e 8b15988bb700`。
- **与 0x10 容量确为两个不同全局**：容量写在 `0x7cf7b1 c705848bb70010000000` = `mov dword ptr [0xb78b84], 0x10`，是独立全局；`0x87c584` 与 `0xb78b84` 相差 `0x300a8`，静态初值 1016 vs 16，引用点集合完全不相交。
- 补充自洽性：`0x7cf77f` 的分配大小 `push 0x140` = 320 = 16 × 0x14，正与 V6/V7 的 0x14 步长和 0x10 容量吻合；`0x3f8`=1016 则与 0x14 槽位无整除关系（1016/20=50.8），进一步说明它是**另一维度的索引界限**（另有 `0x7cfb40 cmp ecx,0x20` 是函数内第三处独立界限）。

---

## V6 · 清理函数 0x7cf6ed 的 0x14 步长全表遍历 — PASS（9/9）

卡片引用的 9 条指令全部与 PE 字节一致：

| 地址 | 实测字节 | 反汇编 | 判定 |
|---|---|---|---|
| 0x7cf70c | `8d700c` | `lea esi, [eax + 0xc]` | MATCH |
| 0x7cf719 | `ff36` | `push dword ptr [esi]` | MATCH |
| 0x7cf728 | `ff7604` | `push dword ptr [esi + 4]` | MATCH |
| 0x7cf72d | `ff359c8bb700` | `push dword ptr [0xb78b9c]` | MATCH |
| 0x7cf733 | `ffd5` | `call ebp` | MATCH |
| 0x7cf735 | `83c614` | `add esi, 0x14` | MATCH |
| 0x7cf738 | `43` | `inc ebx` | MATCH |
| 0x7cf739 | `3b1d948bb700` | `cmp ebx, dword ptr [0xb78b94]` | MATCH |
| 0x7cf73f | `7cce` | `jl 0x7cf70f` | MATCH |

`mismatches=0`；`jl` 目标 `0x7cf70f` 确认是 TSV 指令起点（`6800400000 push 0x4000`），即循环体首条。

**步长主张确认（不是 0xc，不是 0x10）**：循环变量 `esi` 初值 `base+0xc`，每轮 `add esi,0x14`，边界为 `[0xb78b94]`（元素计数），循环体内 `[esi]` 与 `[esi+4]` 即结构体的 **+0xc / +0x10** 两个指针字段。`0x7cf6ed` 入口 `53`（`push ebx`），`0x7cf6f0` 先比较计数、`0x7cf6f7` 把 `[0x7e127c]`（HeapFree）装进 `ebp`、`0x7cf706` 把 `[0x7e1290]`（VirtualFree）装进 `edi`，全程无 `E8` 调用者（V2 已证 0 个），属内部/导出型清理入口。

---

## V7 · 释放路径尾部 0x7cf7e8 — PASS（9/9）

| 地址 | 实测字节 | 反汇编 | 判定 |
|---|---|---|---|
| 0x7cfa97 | `ff700c` | `push dword ptr [eax + 0xc]` | MATCH |
| 0x7cfaac | `ff157c127e00` | `call dword ptr [0x7e127c]` | MATCH |
| 0x7cfabd | `8d0480` | `lea eax, [eax + eax*4]` | MATCH |
| 0x7cfac0 | `c1e002` | `shl eax, 2` | MATCH |
| 0x7cfae1 | `ff0d948bb700` | `dec dword ptr [0xb78b94]` | MATCH |
| 0x7cfae7 | `3b05908bb700` | `cmp eax, dword ptr [0xb78b90]` | MATCH |
| 0x7cfaef | `83e814` | `sub eax, 0x14` | MATCH |
| 0x7cfaf8 | `890d8c8bb700` | `mov dword ptr [0xb78b8c], ecx` | MATCH |
| 0x7cfb03 | `a3908bb700` | `mov dword ptr [0xb78b90], eax` | MATCH |

**「与 V6 共用的 `[base + idx*0x14]` 遍历、+0xc/+0x10 字段、HeapFree 收尾」确认成立**：

- 步长同构：V6 用 `add esi,0x14`；V7 用 `lea eax,[eax+eax*4]` 再 `shl eax,2` = `idx*5*4` = `idx*0x14`，并在钳位分支 `sub eax,0x14`（即取 `(count-1)*0x14`）。两处步长严格相同 = 0x14。
- 字段同构：V6 释放 `[esi]`(=`+0xc`) 用 VirtualFree、`[esi+4]`(=`+0x10`) 用 HeapFree；V7 同样先 `push [eax+0xc]` → `call edi`(=`[0x7e1290]` VirtualFree，`edi` 于 `0x7cfa27` 装载)，再 `push [eax+0x10]` → `call [0x7e127c]`(HeapFree，`+0x10` 同时在 `0x7cfaa1` 出现)。**两函数对同一结构体同偏移同语义**。
- HeapFree 收尾确认：`0x7cfaa6` 压 `[0xb78b9c]`（堆句柄）→ `0x7cfaac call [0x7e127c]`（V8 已解析为 KERNEL32 HeapFree）。
- 表压缩确认：`0x7cfad6 call 0x7ca090` 的目标是 `push ebp; mov ebp,esp; …; rep movs` 型 memmove（`0x7ca098` 起取 `[ebp+0xc]`/`[ebp+0x10]`/`[ebp+8]` 三参），随后 `dec [0xb78b94]` 减计数、`cmp eax,[0xb78b90]`、`mov [0xb78b90],eax` 更新尾指针、`mov [0xb78b8c],ecx` 更新前沿指针 —— 是「删除中间项后前移压紧」的完整实现。

**范围限定（因 V4 修正而补充）**：「V6 与 V7 共享同一 walk 惯用法」这一结论**仅就 `0x7cf6ed` 与 `0x7cf7e8` 两函数之间成立**，成立依据是步长 0x14 与 +0xc/+0x10 字段语义完全同构。但 `0x7cf7e8` 的 `0x7cfaf8` 写**不**与 `0x7cf77f` 的 init 写同函数（见 V4 REFUTED）。`0x7cfb13`（grow/insert，275 条指令，`0x7cfb63`/`0x7cfc08`/`0x7cfdf5` 所在）是**第三个**操作同一张表的函数，其开头同样用 `lea eax,[eax+eax*4]`（`0x7cfb26`）算表尾 —— 即**三个函数**（init / free-one / grow）共享 0x14 步长，卡片只点了两个。

补充（卡片未声称，佐证结构体布局）：`0xb78b88` 是同一结构族的第 4 个全局（8 处引用），在 `0x7cfa27` 被 `shl 0xf` 后加到 `[eax+0xc]`，即「当前块子索引 × 0x8000 的块内偏移」，与 `+0x8` 的位标志（`0x7cfa53 or [eax+8],edx`）配合，说明槽位内既有块指针（`+0xc`）也有空闲链表指针（`+0x10`）。

---

## V8 · IAT 解析与正负对照 — PASS

IAT 解析（pefile 直读 `DIRECTORY_ENTRY_IMPORT`，共 372 槽，`DataDir[1] rva=0x7955c0 size=0x154`）：

| 槽 VA | 卡片声称 | 实测 | 判定 |
|---|---|---|---|
| 0x7e1190 | KERNEL32.dll!HeapDestroy | KERNEL32.dll!HeapDestroy | PASS |
| 0x7e1278 | KERNEL32.dll!HeapAlloc | KERNEL32.dll!HeapAlloc | PASS |
| 0x7e127c | KERNEL32.dll!HeapFree | KERNEL32.dll!HeapFree | PASS |
| 0x7e1290 | KERNEL32.dll!VirtualFree | KERNEL32.dll!VirtualFree | PASS |
| 0x7e1298 | KERNEL32.dll!HeapCreate | KERNEL32.dll!HeapCreate | PASS |

5 个槽全部落在 `.rdata`（file-backed），无占位/转发歧义。

正向对照：

| 对照 | 期望 | 实测 | 判定 |
|---|---|---|---|
| 0x7cf7ac 字节 | `a38c8bb700` | `a38c8bb700` | MATCH |
| 0x7cf7a3 字节 | `8325948bb70000` | `8325948bb70000` | MATCH |
| 0x7cf7e8 入口 | `55`（push ebp） | `55` | MATCH |
| 0x7cf6ed 入口 | `53`（push ebx） | `53` | MATCH |

负向对照：

| 对照 | 结果 |
|---|---|
| 假 VA `0xdeadbeef` | rva `0xde6dbeef` ≥ `SizeOfImage 0x796000` → 不在映像；`get_offset_from_rva` 抛 `"data at RVA 0xde6dbeef can't be fetched"`；字节读取 `UNMAPPABLE`；不属于任何段。**按预期失败** ✓ |
| 假地址 `0x7cf7be` | 原始 E8 扫描命中 **0** 次；且它不是指令起点（是 `0x7cf7bd a1948bb700` 的操作数字节第 1 字节）。**按预期为 0** ✓ |

`0x7cf7be` 这条负向对照正好证明卡片 V2 的方法学有效：单纯在字节流里搜地址串会把 `0x7cf7be` 误认为引用点，只有叠加「必须是指令起点 / 必须在操作数域」的校验才能得到 0。

---

## 附加一致性核查（未列入 V1–V8，供下游判断可信度）

1. **能力上限与槽位大小自洽**：容量 `0xb78b84 = 0x10`(16)，槽位 `0x14`(20 B)，则整表 320 B = `0x140`，正是 `0x7cf77f` 的 `HeapAlloc` 大小参数（`0x7cf77f 6840010000 push 0x140`）。三处互相锁死（0x10、0x140、0x14），任何一处错都会破坏等式 0x10 × 0x14 = 0x140。
2. **计数/指针三元组**：`0xb78b94`=count（可 `dec`/`inc`/`cmp`），`0xb78b90`=tail 指针（可被 `and …,0` 归零、可 `cmp eax` 钳位后写回），`0xb78b8c`=head/前沿指针（4 处引用全在 `0x7cf7e8`/`0x7cfb13` 一线）。三者在 `0x7cf79c/0x7cf7a3/0x7cf7ac` 一次性初始化，在 `0x7cfaf8/0x7cfb03` 一次性回写，生命周期闭合。
3. **段属性**：`0x87c584` 在 `.data` 的 file-backed 区（有静态初值 1016）；`0xb78b84..0xb78b9c` 6 个全局落在 `.data` 的 virtual-only（`SizeOfRawData` 之外、`Misc_VirtualSize` 之内），运行时零初始化 —— 与「必须由 `0x7cf77f` 显式初始化」的语义一致，也解释了为什么这些全局在文件里没有静态初值。
4. **TSV 覆盖完整性**：全部 1392706 行成功解析为整数地址，`min=0x401000 max=0x7e038c`，与 `.text` 范围吻合；V3 的 7 个全局共 79 处出现**无一落在空档**（`orphans` 全空），说明 TSV 在 `.text` 上无缺行。

---

## 判定汇总

| 项 | 结论 | 关键复算数字 |
|---|---|---|
| V1 输入身份 | **PASS** | 3 个 sha256 全等；行数 1392706；ImageBase 0x400000 |
| V2 E8 调用者计数 | **PASS** | 1/0/0/0/1/3/3/0 全中；0x7cf7e8 → 0x7c9406, 0x7d0fd8, 0x7d101c |
| V3 全局引用计数 | **PASS** | 4/21/5/3/16/13/17 全中；8 个指定站点读/写方向全对 |
| **V4 函数边界/归因** | **REFUTED** | 字节事实全对（0x7cfb12=c3、0x7cfb13=55 8bec、264 行连续、0x7cfaf8/0x7cfb03/0x7cfb08 在 0x7cf7e8 内）；**但 0x7cf77f 与 0x7cf7e8 是两个不同函数**（0x7cf77f 体止 0x7cf7bc，中间夹 0x7cf7bd..0x7cf7e7），「same lifecycle function」结论不成立 |
| V5 0x87c584 独立上界 | **PASS** | 27 字节字面量逐字节相同；上界 0x3f8=1016 ≠ 容量 0x10=16；3 处 cmp 全中 |
| V6 0x14 步长全表遍历 | **PASS** | 9/9 条指令字节一致；`add esi,0x14`；`jl 0x7cf70f` |
| V7 释放路径尾部 | **PASS** | 9/9 条指令字节一致；`idx*5<<2`=0x14；HeapFree@0x7e127c |
| V8 IAT + 正负对照 | **PASS** | 5/5 导入名精确匹配；4 个正向全 MATCH；2 个负向按预期失败 |

**AUDIT_FINAL = PARTIAL**

7 项 PASS，1 项 REFUTED（V4）。V2/V3/V5/V6/V7/V8 的每一个具体地址、字节串与计数都在本机静态字节上独立复现成功，且用两条互不依赖的方法（TSV 索引 / 原始字节扫描）交叉验证，结论一致。

**唯一的 REFUTED 是 V4 的归因子句**：卡片声称 `0x7cfaf8`/`0x7cfb03` 的写与 `0x7cf77f` 的 init 写「属于同一 lifecycle 函数」。字节层面卡片引用的每个地址都对，但函数层面不成立 —— 实测函数边界为 `0x7cf77f..0x7cf7bc`（init，15 条指令）与 `0x7cf7e8..0x7cfb12`（free-one，264 条指令）两个独立函数，中间还隔着 `0x7cf7bd..0x7cf7e7`（lookup，14 条指令）。正确表述应为「同一 lifecycle **状态**（同一组全局游标 + 同一张 0x14 步长表），但分散在多个函数中」。

修正后的三点注意事项：
1. **`0x7cfb00` 是 `0x7cf7e8` 内部的第二汇聚点**（由 `0x7cfa1b je` 与 `0x7cfa92 jne` 进入），因此 `0x7cfaf8` 只在一条分支上执行；这不影响「三者同属 `0x7cf7e8`」的子结论。
2. **`0x7cf70c` 的字节编码是 `8d700c`**（`lea esi,[eax+0xc]`，ModRM=0x70），卡片只给了反汇编文本、未给字节。下游若自行按 `8d460c` 做字节锚点匹配会误判 MISMATCH。
3. **执行者产物存在同族归因错误**：`_r300/cardA_lifecycle/SUMMARY_A.md` 与 `_r300/EVIDENCE_R300_STATIC.md` 把 `0x7cfb63`/`0x7cfc08`/`0x7cfdf5` 记为「在 0x7cf7e8」，实测三者全在 `0x7cfb13..0x7cfe1b` 内。该错误不改变 V3 的 7 个计数（全对），但会强化「单函数完成 init+free」的错误印象。
