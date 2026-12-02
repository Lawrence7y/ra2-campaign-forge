# R292 证据总表 · gamemd.exe 静态本体（模式全局 0xa8b238 + 相位状态机 0x52d9a0）

## A · 开局问题与判据

问题：全局 dword 0xa8b238 在 Init.CPP 的 0x52d9a0 中承载什么？它与「战役 / 遭遇战 / 联机」三态如何对应？

判据（三条，缺一不可）：① 0x52d9a0 是每局初始化函数（体内含 Init.CPP 字面量）；② 0xa8b238 的取值集合可从立即数写站点穷举出且与字面量分支一一对应；③ 全语料的读取方按取值分别形成不同语义簇。

## B · 0x52d9a0 的真实边界（订正 R291 的 0x52f3f0 假设）

R291 用「下一个 call 目标」当函数上界，得到 0x52f3f0，把 0x52ec00 之后的 11 个无关小函数吞进本函数。本轮的边界口径改为**栈调整配对 + 跳转表位置**：

- 0x52d9a0 是 `sub esp, 0x110`；0x52d000..0x530000 区间内该形态**仅此 1 处**。
- 配对的 `add esp, 0x110` 共 4 处：0x52e810 / 0x52e858 / 0x52e871 / 0x52eb51，全部在 0x52d9a0..0x52eb58 内。
- 0x52eb57 是 `ret`，0x52eb58 起是 5 个跳转表（19+6+5+5+5 dwords，共 160 字节），表后 0x52ebf9..0x52ebff 共 7 条 nop 填充，0x52ec00 起是另一函数（`sub esp, 0x10`）。

⇒ 本函数真实范围 **0x52d9a0..0x52eb57，长度 0x11b7，1148 条指令**。R291 台账「0x52d9a0 的下一个入口是 0x52f3f0」是 call 目标口径产物，不是函数边界。

反控：5 张表共 40 个 dword（去重后 33 个不同目标）**无一**落在 0x52eb58..0x52ebf8 内；函数内全部条件跳转目标**无一**落在该区间 ⇒ 该区间确为非代码数据。

## C · 0xa8b238 写站点穷举（30 处）

| 形态 | 数量 | 站点 |
|---|---|---|
| mov 立即数 | 5 | 0x52dd61 <- 4 / 0x52dd7f <- 3 / 0x52e10f <- 5 / 0x52e3c6 <- 3 / 0x5efdc3 <- 0 |
| mov 寄存器 | 25 | 0x48cf94 0x52e175 0x52e1fe 0x52e213 0x52e2b3 0x52e2fa 0x52e337 0x52e42b 0x52e553 0x52e577 0x52e599 0x52e5b6 0x52e5d4 0x5ef720 0x5ef73a 0x5ef842 0x5ef85a 0x5efdab 0x5efde3 0x5efdf6 0x67e4e8 0x77b532 0x77b562 0x77b585 0x77b5d2 |

其中 16 处在 0x52d9a0 体内。寄存器形态的来源已逐个回溯：ebx 在 0x52d9a0 体内只有 4 处写且全是 `xor ebx, ebx`（0x52d9c4 / 0x52e0fe / 0x52e342 / 0x52e5e1）⇒ 该函数内寄存器形态写恒为 0；edi 在 0x52e24a `mov edi, 0xa8dc2c` 后随即归零；ebp 在 0x77b2a0 内由 0x77b35b / 0x77b39b / 0x77b51f 三处 `xor ebp, ebp` 归零，故 0x77b532 / 0x77b562 / 0x77b585 / 0x77b5d2 四处写的也是 0，不是 -1。

⇒ **实际写出的取值集合 = {0, 1, 2, 3, 4, 5}**（已回溯全部 25 处寄存器形态，无一写出负值或 6 以上）。读取侧另有 16 处 `cmp [0xa8b238], ebp`，ebp 在这些上下文亦为 0，不构成 -1 取值证据 —— R292 之前把「ebp 多为 -1」当默认假设，本轮实测推翻，如实登记。反控：值 2 从无立即数写入（唯一进入点 0x5efd95 `mov esi, 2` → 0x5efdab），6 与负数从未出现。

## D · 19 项相位表 0x52eb58（索引 = esi + 1）

0x52dcd5 `lea eax, [esi + 1]` / 0x52dcd8 `cmp eax, 0x12` / 0x52dcdb `ja 0x52e446` / 0x52dce1 `jmp [eax*4 + 0x52eb58]`。表内容（idx → 落点）：

| idx | esi | 落点 | 语义 |
|---|---|---|---|
| 0 | -1 | 0x52dce8 | 无场景/未选择 |
| 1 | 0 | 0x52e446 | 共同收尾 |
| 2 | 1 | 0x52dd39 | 分配 0x100 缓冲（0x60d380）载入存档 |
| 3 | 2 | 0x52dd57 | **置 mode = 4**（ecx=2 → 0x53f1f0） |
| 4 | 3 | 0x52dd75 | **置 mode = 3**（ecx=1 → 0x53f1f0） |
| 5 | 4 | 0x52dd93 | 载入 0x52d790 回调 |
| 6 | 5 | 0x52ddab | — |
| 7 | 6 | 0x52ddba | — |
| 8 | 7 | 0x52e764 | — |
| 9 | 8 | 0x52df05 | 0x52dcb1 分支置 esi=8 后进入 |
| 10 | 9 | 0x52e0be | 递增 0xa8e7ac 计数 + 0x52cb90 |
| 11 | 10 | 0x52e105 | esi=1 |
| 12 | 11 | 0x52e10f | **置 mode = 5** |
| 13 | 12 | 0x52e446 | 共同收尾 |
| 14 | 13 | 0x52de4c | — |
| 15 | 14 | 0x52de72 | — |
| 16 | 15 | 0x52ded3 | — |
| 17 | 16 | 0x52e119 | 汇合点（遍历 HouseType 表调 [eax+0x64] 后按 mode 二次分派） |
| 18 | 17 | 0x52e119 | 与 idx 17 共享 |

第二次分派：0x52e158 `cmp eax, 5` / 0x52e15b `ja 0x52e344` / 0x52e161 `jmp [eax*4 + 0x52eba4]`（6 项，按 mode 0..5）。第三次：0x52e342..0x52e356，`lea eax, [ecx-1]` / `cmp eax, 4` / `jmp [eax*4 + 0x52ebd0]`（5 项，mode 1..5，4 项落 0x52e5e3 只做 `cmp 4` 后继续）。

## E · 模式取值的字面量锚定

| 值 | 锚点 | 判定的模式 |
|---|---|---|
| 0 | 0x5efdc3（0x5ef240 内，读存档失败回退） | 无场景 / 空 |
| 1 | 0x5f0049 / 0x5f0865 / 0x5f0951 / 0x5f0f35 / 0x5f1021，全部落在 0x5f0040 / 0x5f0690 / 0x5f0d60，三函数字面量均为 D:\ra2mdpost\NullDlg.CPP | **单人战役**（NullDlg = 单人对话宿主） |
| 2 | 0x48cfdc（0x48ccc0，字面量 D:\ra2mdpost\Conquer.CPP） | **联机 / 互联网**（Conquer.CPP） |
| 3 | 0x540075 / 0x68614c / 0x693c1e（0x53fa90 / 0x685dc0 = Scenario.CPP / 0x693b70） | **遭遇战单机**（Scenario.CPP 宿主，1 名人类玩家） |
| 4 | 117 站点、69 个函数（最广），含 0x46fb50 = CampScor.cpp、0x685dc0 = Scenario.CPP | **战役进行中**（CampScor = 战役评分） |
| 5 | 0x5d614f / 0x67e3bd / 0x67f72e / 0x687b18 | 联机局内 / 网络会话态 |
| 0（另一路） | 16 处 `cmp [0xa8b238], ebp`，ebp 在这些上下文中为 0 | 「非 0」判断的另一写法，非独立取值 |

0x52d9a0 体内直接推送的锚点字面量：INTRO（0x52d9af / 0x52dcb6 / 0x52dee2 / 0x52e29e）、Loaded recording values for scenario : %s（0x52dc17 / 0x52e509）、Init.cpp - GAME_INTERNET（0x52e239）、Return from WOL to play a %d player game（0x52e2d2）、About to load a %d player game（0x52e642）、D:\ra2mdpost\Init.CPP（4 处断言）。0x52e2cb 与 0x52e63b 两处都读 0xa8da84（场景房描述符 Count，见 R291 H 段）作为玩家数入参。

## F · 0x53f1f0 = 人类玩家数写入器，0x828140 = 人类玩家数

- 0x53f1f0 全体：`mov dword ptr [0x828140], ecx` / `ret`，全语料唯一写者。
- 唯一两个调用点：0x52dd6b（mode 4 前 ecx=2）、0x52dd89（mode 3 前 ecx=1）⇒ 战役=2 人（人类+电脑）、遭遇战单机=1 人。
- 消费侧：`mov reg, [0x828140]` 8 处，随后比较 ==1 共 5 处（0x53ecfe / 0x53ed3a / 0x53ed7a / 0x53ee05 / 0x53f108）、==2 共 2 处（0x53ee7a / 0x53ef6a），另有 0x53f200 直接 `cmp [0x828140], 2`。无 ==3。
- 宽度语义：0x53ecf8..0x53ed19 —— 人数 ==1 时用 dword 键（`mov edx, [ecx]` / `mov [eax], edx`），否则用 word 键（`mov cx, [esp+0xc]` / `mov [eax], cx`）。⇒ 该字段是 10 字节键的比较策略开关（单人只比低 32 位，多人比全部）。

## G · 0x53ecb0 = 十字节 0xFF 填充器（订正 B 卡的「本类专用构造子」）

0x53ecb0 全体 13 条：`mov eax, ecx` / `mov cl, 0xff` / 10× `mov byte [eax+k], cl`（k=0..9）/ `ret`。全语料 **64 个直接调用点**，其中仅 31 处在调用点前 0x28 字节内有 `lea ecx, [reg + 0x28]`。⇒ 它是通用的「10 字节键置全 0xFF（无效键）」工具，不是描述符专有；B 卡把它当作 0x85 对象 +0x28 的专属构造子，语义正确但归属表述过强。

填充后的比较器在 0x53ee73 / 0x53ef63：`mov reg, [0x828140]` / `cmp reg, 2` ⇒ 0xFF 键在 2 人及以上被当作「未匹配」。

## H · 0x85 描述符类指纹

以「push 0x85 后 0x40 字节内同时出现 `lea ecx, [reg+0x28]` 与 `call 0x53ecb0`」为指纹，30 处 push 0x85 中 **29 处命中**，唯一未命中的 0x5bacc0 其后是 `mov [ecx+0x1254]`（写 HouseClass 而非分配）。⇒ 0x85 是「含 +0x28 十字节键的场景房描述符」的尺寸常量，29 个分配点属同一类。

## I · 复算与反控

- m01_mode_verify 16/5（5 个 FAIL 全为本方判据写错：写站点口径漏排 cmp、push 字面量正则写成 6 位十六进制、0xa8b23c 反控选错偏移、函数内 ret 判定错、立即数写口径未排寄存器）→ 逐条改正后 m02/m03 全绿。
- m02_disp_bounds 16/0：边界配对、4 处 epilogue、表全落函数内、30 写站点、5 立即数、117 个 `cmp 4`。
- m03_mode_semantics 21/0：0x53f1f0 唯一写者与两个调用点、0x48d080 的 14 步分派序列、6 条字面量精确匹配（去尾换行）、mode 1 三函数归属、internet/WOL/load 三处 0xa8da84 取值。
- m04_audit_recalc_A 19/2（2 个 FAIL 是 A 报告的口径不严谨，见下）→ m05_reads_dual 9/0 用双口径补齐。
- m06_b_recalc 22/0、m07_class_fingerprint 9/0、m08_mode_names 18/0、m09_phase_table 17/0。
- 反控全过：0xa8b238 无立即数 6 / -1 / -2；0x828140 唯一写者；0x53ecb0 的 64 个调用点中 33 处无 0x28 前缀；跳转表 40 个目标零落入表区间；描述符族对 esi 的 dword 写偏移仅 {0x4b, 0x53, 0x73}。
- 基座 gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、insn.tsv 1392706 行；全程只读 insn.tsv，未重扫 .text、未开 detail、无孤儿进程。

## J · A 报告的两处口径缺陷（本轮复算发现）

1. 「byte 读 92 / dword 读 68」不可复算，因为口径未声明：实测 byte mov/movzx/movsx 非栈 83 + byte cmp/test 9 = 92；dword call 间接 60 + dword mov 8 = 68。数字本身对得上，但报告未写明「含 cmp 形态」「dword 的 68 里 60 是 call 间接引用」。若只数 mov 则得 83 与 13。
2. 「0x689e90 有 145 条 push 0x8xxxxx 字面量」实为 145 条 `push 0x8xxxxx`（5~6 位十六进制）全形态，含 0x83de70 这类 6 位地址与 0x81a7a8 这类不同段地址，报告措辞「push 0x8xxxxx 形态字面量」正确，但读作「字符串字面量」会误解 —— 其中只有一部分是可打印串。

## K · 未取得

1. mode 5 的精确业务名（现仅知落点四处，均无 Init.cpp 类字面量）。
2. mode 3 与 mode 4 的差别为何是「1 人 vs 2 人」而非「遭遇战 vs 战役」的直接字面量证据（现为间接：0x53f1f0 的 ecx 取值 1/2 与 CampScor.cpp 的宿主归属）。
3. 0xa8b238 的初值来源：全语料无任何负值写入，16 处 `cmp ..., ebp` 的 ebp 实测为 0；该全局是 .bss（0xa8b238 落在 .data 之后的未初始化区）还是启动期被显式置 0，静态不可区分。
4. 0x828140 的语义边界（人数 vs 「非电脑玩家数」）需动态验证，静态不可区分。

## L · 跨家族审计（#1078 deepseek-v4.1-flash，只读）与主会话复算

审计结论 13 条：A1/A2/A3/A5/B1/B4/B5 CONFIRMED；A4/A6/B2/B3 PARTIAL；B6 REJECTED。全部 13 条已由 `_r292/m11_audit_recalc.py` 18 PASS / 0 FAIL 独立复算，采纳如下：

1. **A4 PARTIAL 采纳**：0x64c9f4 的清零确实在 EXIT（事件类型 0x13）分支，但另受 `test byte ptr [0xa8d5f8], 2`（0x64c9c3）门控 —— A 报告未记该前置条件。事件类型 0x13 的 6 个比较站点为 0x64c44e / 0x64c644 / 0x64c7b6 / 0x64c87d / 0x64c91b / 0x64c9e2。
2. **A6 PARTIAL 采纳**：92 / 68 / 0 三数可复现，但口径不对称 —— byte 的 92 = mov 类 83 + cmp 类 9；dword 的 68 = 间接 call 穿越 60 + mov 类 8。**68 里有 60 条根本不是字段读，是 `call dword ptr [reg+0x1ec]` 的虚调用位移**，把两者相加称「读站点」会误导。已在 §I 与我方 m05 中按双口径分列。
3. **B2 PARTIAL 采纳**：+0x28 的 10 字节 0xFF 填充成立，但「10 字节」被同族函数 0x5e1360 的 12 字节写回（0x5e1366 `mov [eax], ecx` / 0x5e136e `mov [eax+4], edx` / 0x5e1377 `mov [eax+8], ecx`）削弱；且 B 的「无 vtable ⇒ 非虚函数对象」是无效推理（不构成排除）。我方 §G 的「通用十字节填充器」结论（64 调用点中仅 31 处带 0x28 前缀）与此互证。
4. **B3 PARTIAL 采纳**：0x696f90 语义全对，HouseType 有 0xa83c9c 指针表硬证；但 B 的字段行只列 3 个 +0x4b 写站点，全语料实为 30 处（我方 m06 已列）。
5. **B5 补注采纳**：+0x73 另有三处插入路径用立即数 -1（0x5bad67 / 0x5badff / 0x6ad69c），不只 ebx。
6. **B6 REJECTED 采纳（本轮最实质订正）**：B 声称「+0x00..+0x7b 全覆盖、0x7f..+0x84 无字段」被两条独立证据推翻：
   - **漏字段 +0x48 / +0x49（byte）**：0x5c401e `8a 46 48 mov al,[esi+0x48]`；0x5c3f96 `8a 46 49`、0x5c400a `c6 46 49 00`、0x5c4196 `8a 46 49`、0x5c4282 `c6 42 49 01`。五站点全落描述符体 0x5c3ec0，B 字段表完全没有这两行。
   - **+0x7f 是活字段（dword 指针）**：0x5dcf99 `mov edx,[0xa8da78]` → 0x5dcf9f `mov eax,[edx+esi*4]` → 0x5dcfa2 `8b 50 7f mov edx,[eax+0x7f]` → 0x5dcfa5 `test edx,edx` → 0x5dcfa7 `jne` → 否则 push 0x831288「D:\ra2mdpost\netdlg2.cpp」+ 0x831460「GUI:HostNoMap」+ call 0x734e60 走致命错误。`test/jne` 证明它是判空后使用的指针，不是分配余量。
   - 同区间另两处非写访问：0x78a3f6 `call dword ptr [eax+0x7c]`、0x7a5457 `call dword ptr [edx+0x84]`（虚调用，说明 +0x7c / +0x84 也承载指针）。

⇒ 描述符字段至少延伸到 **+0x84**，B 报告「133 字节中 0x7f..0x84 仅为分配尺寸余量」的推断作废；本轮把该对象定性为「字段区 +0x00..+0x84 已证，+0x85 之外无剩余」。
