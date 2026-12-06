# S444-R444-B SUMMARY_B（executor=hy4 / 静态只读）

- 轮次：`ACTUAL_ROUNDS: 16`
- 加班：`OVERTIME: none`
- 输入：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
  - SHA256 实测 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，与调度卡期望一致（`SHA256_MATCH=True`）。
  - ImageBase `0x400000`，VA→raw = `VA-0x400000`；`.text` 段经 pefile 校验存在。
- 方法：仅 Capstone `detail=True` 三处有界窗口（0x110 + 0x80 + 0x80 字节）；全 `.text` 只做 imm32 字面原始字节扫描（无 detail 全段）；未启动 gamemd.exe，未做运行期推断，未猜符号名/类名。
- 产物：`EVIDENCE.md`、`evidence.py`、`result.txt`（`result.txt` sha256 = `c07ea721e52cdeea7c5cd38bd1e3a8a9483a15c8216300b36292297d700d8fd1`，423 行）；本文件 `SUMMARY_B.md`。

## 结论（严格按可区分观察判定）

### 1. 0x7D0308 二级解引用取的是 `eax+0x10`，非 R443 隐含的 `eax+0xc`
- `0x7D0308` 精确字节 `8b 40 10`（8 字节窗口 `8b401083a488c400`）= `mov eax, dword ptr [eax+0x10]`。
- 入口 `0x7D02BE`：`a1908bb700 mov eax,[0xB78B90]`，故此处二级指针 = `[[0xB78B90]+0x10]`。
- 快照（EVIDENCE §4）：
  - `@0x7D02D9`: `eax = mov([0xB78B90])`；`ecx = add(shl(mov([0xB78B88]),0xf), mem[eax+0xc])`。
  - `@0x7D0308`/`@0x7D030B`: `eax = mov([old_eax+0x10])`；但 `ecx = mov([0xB78B88])`（**于 `0x7D0302` 重装载**，覆盖了 `0x7D02D9` 的 add 结果）；`edx = shr(0x80000000, cl)`（`@0x7D02F8`）。
- 因此 R443 所述 "`0x7D02D9 add ecx,[eax+0xc]` → `0x7D030B and [eax+ecx*4+0xc4]`" 的**同一 ecx 链被 `0x7D0302` 打断**；不能静态认定 `0x7D030B` 索引等于那个 add 结果。

### 2. 二级指针后续用向：`0x7D030B` 唯一直接写；同窗内出现一次间接逃逸
- `0x7D030B` 精确字节 `83 a4 88 c4 00 00 00 00`（正控 POS1 MATCH=True）= `and dword ptr [eax+ecx*4+0xc4], 0`。
- 紧邻前文 `0x7D0308` 取二级指针后，到首 `ret`（`0x7D038E`）之间，W1 内**无 call/jmp 把该 eax 作参数**（首 ret 前 3 处 call：`0x7D02E2 call [0x7E1290]`、`0x7D034F call [0x7E127C]`、`0x7D0379 call 0x7CA090`；均非该 eax 的传递证据，且前三处早于/远离二级指针写入点）。
- W1 中该 eax 在 `0x7D0308` 之后未见写全局，也未见再被改写；`0x7D030B` 后 W1 不再有 `[eax+...]` 访存。
- 同函数 W1 内存在边界型常量/比较：`0x7D033B cmp dword ptr [0xB78B94], 1`、`0x7D0355 mov eax,[0xB78B94]`、`0x7D035A mov edx,[0xB78B98]`、`0x7D0381 dec [0xB78B94]`、`0x7D0387 and [0xB78B90],0`；但这些是**对全局槽** `[0xB78B94]/[0xB78B90]` 的操作，静态上**不能证明**它们约束了 `0x7D030B` 的 `ecx` 索引（ecx 来自 `[0xB78B88]`）。
- 判定：`0x7D030B` 是 `and [eax+ecx*4+0xc4],0` 形式（对象内 `disp=0xc4` 数组位写），**且**同窗内 `0x7D0313/0x7D031E/0x7D0330` 等处再次 `mov eax,[0xB78B90]` 后配合 `0x7D034F call [0x7E127C]`（参数含 `push [0xB78B9C]`）——二级指针是否“仅在同一对象数组写中使用”**不能静态闭合**；同时 ecx 索引的边界约束未被证明。按调度卡三选一：**H3 静态不可判**（偏向 H1 的形态，但缺“有界/索引受控”的可证链；H2 的“写全局/作 call 参数”在 W1 内亦无直接证据）。
- 明确不升格：不把 `eax+0x10` 的数据等价说成“函数指针/回调”，不把 `[0xB78B90]` 说成运行期对象身份。

### 3. 0xB78B8C 第三槽：独立槽（4 处引用中无同函数同基址算术关联）
指定 4 引用逐处（EVIDENCE §9）：

| 引用 VA | 实际指令起点 | 字节 | 编码 | RW | 所属窗口/首 ret | 同窗 90/88 命中 |
|---|---|---|---|---|---|---|
| 0x7CF7AD | 0x7CF7AC | `a38c8bb700` | MOFFS A3 abs disp32 | W `[0xB78B8C]<-eax` | W2 / 0x7CF7BC | 0 |
| 0x7CFAFA | 0x7CFAF9 | `0d8c8bb700` | imm32 字面（`or eax,0xB78B8C`） | IMM-DATA | W3 / 0x7CFB12 | 3（见下） |
| 0x7CFB64 | 0x7CFB63 | `a18c8bb700` | MOFFS A1 abs disp32 | R `eax<-[0xB78B8C]` | 窗口外 | 0 |
| 0x7CFC0A | 0x7CFC09 | `1d8c8bb700` | imm32 字面（`sbb eax,0xB78B8C`） | IMM-DATA | 窗口外 | 0 |

- 指定 VA 均为 disp32/imm32 字面所在字节（如 `0x7CF7AD` 是 `a3 8c 8b b7 00` 的 `8c` 位），解码指令起点回退 1 字节，已逐处记录前后 6 字节。
- 全 `.text` imm32 字面扫描：`8C 8B B7 00` 命中 **4** 处，恰为上述 4 处；无遗漏。
- `0x7CFAF9` 的同窗确有 3 处 90/88 引用（`0x7CFAE7 cmp eax,[0xB78B90]`、`0x7CFB03 mov [0xB78B90],eax`、`0x7CFB08 mov [0xB78B88],esi`），但其自身的寄存器上下文为 `eax=sub(or(?eax,0xB78B94),0x14)`、`ecx=mov([0xB78B98])`，且 `0xB78B8C` 在此是 **imm32 立即数参与 ALU**（`or eax, imm`），**不是** `[0xB78B90]/[0xB78B88]` 的同基址/同 ecx 算术链；不构成“同一 eax/ecx 基址”的同构证据。
- 另三处的 `0xB78B8C` 是**独立绝对槽**读写或纯立即数（W2 的写 `a3`、窗口外的读 `a1` 和 `sbb imm`），均不与 `0xB78B90/88` 共用 eax/ecx 基址算术。
- 判定：**独立槽**。正控 POS2 `0x7CFB03 a3908bb700 mov [0xB78B90],eax` MATCH=True；反控虚构 `0xB78B8E` 字面 `8e8bb700` 全段命中 **0**（EXPECT_ZERO=True）。

## 门禁自检
- 仅写 `EVIDENCE.md`、`evidence.py`、`result.txt`、`SUMMARY_B.md` 四文件；未触碰 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE。
- 三窗口 detail 总量 < 64KB；全 `.text` 扫描仅原始字节比较、无 detail 常驻。
- 所有数字实测；保留 `ACTUAL_ROUNDS` / `OVERTIME` 占位供主会话回填。
