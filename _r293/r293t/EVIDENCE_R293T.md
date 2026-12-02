# R293T 证据：0x490490 清理序列语义 + +0x38 vptr 形态寄存器溯源

本轮代号 R293T，静态本体主攻。所有数字先实测再填。EXE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；insn.tsv 1392706 行严格升序；symbols.json 988 类 / 954 distinct vtable_va（含 0x7eed20）。

## 两个游戏代码问题与判据

问一：0x490556（+0x38 vptr 形态）所在函数内 0x4904a6..0x4908c8 的清理序列是运行时循环还是编译期展开？它操作什么字段、通过什么调用释放？
判据：窗口内是否存在向后条件跳转与归纳变量加法；若有则循环，若无且字段按编译期常量步进排列则展开；间接调用的目标位移与写回形态决定它是虚析构/释放还是普通字段赋值。

问二：四处严格形态的比较指令为何 opcodes 不同（3bcf / 85c9 / 3bcf / 3bcb），它们是否都是 this->+0x38 成员的判空？
判据：从比较指令回溯两个寄存器到函数入口后的最近写入；若一个寄存器是 [esi+0x38] 加载值、另一个是已证实为 0 的异或结果（或同一寄存器），则为判空；若两者均为对象成员地址则为 member-to-member 比较。

## 实测结论

### 问一：0x4904a6..0x4908c8 是编译期全展开清理序列，不是运行时循环

- 含 0x490556 的函数入口 0x490490（push esi / 56），首 ret 0x490b8a（c3），共 630 条指令。
- 窗口 0x4904a6..0x4908c8 内向后条件跳转数 = 0，无归纳变量加法；字段位移 0x8..0x7c 步进 4，随后 0x8c/0x90、0x80/0x84/0x88、0x94 等，系编译期展开。
- 窗口内 56 个 call 全为 2 字节寄存器间接 ff10（call [eax]）或 ff12（call [edx]），目标位移均为 0；无直接 call。
- 0x38 子句：0x490556 mov ecx,[esi+0x38]；0x490559 cmp ecx,edi；0x49055b je 0x490563（跳过间接调用）；0x49055d mov eax,[ecx]；0x490561 call [eax]；0x490563 mov [esi+0x38],edi（edi=0，写回清零）。PE 原始字节 8b4e38 3bcf 7406 8b01 ff10 897e38。
- 函数内 0 个匹配 symbols.json vtable_va 的立即数、0 个 disp0 的 vptr 存储、0 个 0x10..0x2000 的 push 分配大小 ⇒ 函数体内无类身份线索（Card A 原始判据成立）。
- **主会话增量：调用方回溯补出类身份**。0x490490 有 3 个直接调用方（TSV 操作数与 PE E8 双证一致）：0x49040a、0x4911df、0x49121a。其中 0x490400 与 0x491210 两个薄壳在调用前 `mov [esi],0x7e5358`（c70658537e00），0x7e5358 在 symbols.json 解析为 **ConvertClass**（vfunc_count=1，唯一虚函 0x491210，恰是第三个调用方入口；col=0x7fd3e8，td=0x81dc98）。全语料 `mov [reg],0x7e5358` 恰 3 处：0x48e93b、0x490404、0x491214；0x48e740 是 ConvertClass 构造函数（清字段 + 装 vptr + push 0x100/call 0x7c8e17 分配缓冲）。⇒ 0x490490 是 ConvertClass 的成员清理/析构辅助，+0x38 pointee 属 ConvertClass 的成员对象族。这属于 R293S 结转的"调用方实参回溯"独立证据线，与 Card A 只查函数体内立即数的口径不矛盾。
- 判据闭合：无向后跳转 + 字段常量步进 + 间接调用 disp0 + 写回清零 ⇒ 编译期展开的成员对象逐个虚调用释放，不是元素数组循环。

### 问二：四处严格形态全部是 this->+0x38 成员判空

站点字节（TSV 与 PE 原始字节一致）：
- 0x490556 = 8b4e38 3bcf 7406（cmp ecx,edi）
- 0x5d7f56 = 8b4e38 85c9 7406（test ecx,ecx）
- 0x5f1966 = 8b4e38 3bcf 7409（cmp ecx,edi）
- 0x5d5d59 = 8b4e38 3bcb 7406（cmp ecx,ebx，参考正控）

寄存器溯源（最近写入）：
- 四处第一指令均为 mov ecx,[esi+0x38]，esi 来源于入口 mov esi,ecx（this）。
- 0x490494 xor edi,edi ⇒ 0x490556 的 edi 恒 0；0x5f1964 xor edi,edi ⇒ 0x5f1966 的 edi 恒 0；0x5d5d25 xor ebx,ebx ⇒ 0x5d5d59 的 ebx 恒 0；0x5d7f56 用同一寄存器 test。
- 判定：三处 cmp reg,zero-register 与一处 test reg,reg 编码不同但语义同为判空；无 member-to-member 比较。
- 分支：taken 侧 je 跳到清零/返回指令，跳过 ff /2 间接调用；fall-through 侧 mov reg,[ecx] 取 vptr 首 dword 后 call [reg]。

### 宽口径统计（口径差异记录）

Card B 口径：首指令 mov e??,[e??+0x38] 且机器码恰 3 字节（TSV bytes 6 位 hex、以 8b 开头），第二指令 bytes 为 3bcf/85c9/3bcb。实测：3bcf×3（0x490556/0x59e2f2/0x5f1966）、85c9×16、3bcb×4。
主会话另一口径（含 4 字节 SIB 编码如 8b442438 的 [esp+0x38]）：85c9×25。两者不矛盾，差异源于首指令字节长度限制；本轮采信 Card B 口径与卡面一致。
0x59e2f2 位于另一函数 0x59d510（首 ret 0x59e533，1008 指令），首指令 8b4838（mov ecx,[eax+0x38]），edi 于 0x59e2e8 xor edi,edi 清零，紧邻 0x59e2ea 的另一 +0x38 读取为 8b4c1138（[ecx+edx+0x38] 索引形式）。属同家族变体，非 8b4e38 严格 sites。

## 正反控与主会话复算

- 正控：四处严格形态 PE 原始字节逐字节匹配；symbols.json 0x7eed20 存在；0x490494/0x5f1964 = 33ff（xor edi,edi）；0x5d5d25 = 33db（xor ebx,ebx）；窗口内 56 个 ff10/ff12。
- 反控：窗口内 0 向后跳转；0x490490 函数内 0 vtable_va 立即数、0 vptr 存储；0x490563 写回 897e38；Card B 零 vtable-immediate store 断言成立。
- 主会话 lead_recalc.py：34 PASS / 0 FAIL（含函数边界、字节、统计口径、正控、反控）。
- 执行卡：task 1194（cardA）实跑 14 轮无 OVERTIME，33 PASS / 0 FAIL；task 1195（cardB）实跑 40 轮无 OVERTIME，58 PASS / 0 FAIL。Card B 诚实标注 symbols.json vtable_va 实测 954（卡面 955 有误），主会话复算确认 954。
- 静态不可判：运行期实例地址、动态类型、间接调用落点（须 win-main，本轮不自称）。

## 产物

- _r293/r293t/cardA/cardA.py + cardA.txt + cardA_full.txt
- _r293/r293t/cardB/cardB.py + cardB.txt
- _r293/r293t/lead_recalc.py（主会话复算）
- _r293/r293t/audit/（DeepSeek 跨家族只读审计，结论见 EVIDENCE_R293T.md 审计节）
