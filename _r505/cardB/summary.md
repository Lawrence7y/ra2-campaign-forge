# S505-R505-B · 0x4af2eb 之后四个栈槽写点的新函数边界与虚表簇归因

## 取证口径

- 目标文件：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x400000。
- 节表：.text 0x401000 / .rdata 0x7e1000 / .data 0x812000 / .rsrc 0xb7a000 / .detour 0xb93000。
- 全 .text 仅用 64KB 分块 disasm_lite（E8 总数 55424、E9 总数 12008、23 个关注函数入口），detail=True 只用于 0x4af292..0x4af900 小区间与命中地址单独解码；未启动 gamemd.exe，未做动态注入。
- E8 字节独立复核先按 disasm_lite 指令起点对齐，避免 0x6c404b 处 enter 指令内的伪 E8 字节造成假阳性；对齐后 lite 与字节扫描逐入口零差异。
- 函数内可达性用 leader 基本块 + 直接 Jcc/JMP 与 fallthrough 区间内边做 BFS；只统计本函数区间内路径，不跨 ret。

## 字节锚点与正反控

- 七处锚点全部精确匹配：0x4af292 c23800、0x4af2eb 89542414、0x4af5c2 c7067c7f7e00、0x4af7a3 c7067c7f7e00、0x4af843 c744241400000000、0x4af86d c744241400000000、0x4af889 895c2414。
- detail 解码分别为 ret 0x38、mov [esp+0x14],edx、mov [esi],0x7e7f7c、mov [esi],0x7e7f7c、mov [esp+0x14],0、mov [esp+0x14],0、mov [esp+0x14],ebx。
- 正控全非零：[esp+0x14] 写点 4、虚表写点 9、函数 E8 入站合计 13、精确锚点 7。
- 负控全零：错锚 +1/+2 命中 0，deadbeef 区间命中 0，全 .text 对齐 dword deadbeef 命中 0。

## 函数边界表

区间 0x4af292..0x4af900 共 666 条指令，切出 23 个段，其中 ret 30 处、直接 Jcc 33 处、直接 JMP 3 处、E8 调用站点 21 处、prologue 候选 83 处。四个写点与九处虚表写点的归属段如下。

| 函数入口 | 区间 | ret | 含写点 |
|---|---|---|---|
| 0x4af292 | 0x4af292..0x4af292 | 0x4af292 ret 0x38 | 无，0x4aed70 函数的结束 |
| 0x4af2a0 | 0x4af2a0..0x4af32d | 0x4af32d ret 0x2c | 0x4af2eb |
| 0x4af540 | 0x4af540..0x4af5d9 | 0x4af5d9 ret | 0x4af5c2/0x4af5c8/0x4af5cf |
| 0x4af5e0 | 0x4af5e0..0x4af60c | 0x4af60c ret | 0x4af5e3/0x4af5e9/0x4af5f0 |
| 0x4af780 | 0x4af780..0x4af7fc | 0x4af7f4 ret 8、0x4af7fc ret 8 | 0x4af7a3/0x4af7a9/0x4af7b0 |
| 0x4af800 | 0x4af800..0x4af8dc | 0x4af8c0 ret 0xc、0x4af8dc ret 0xc | 0x4af843/0x4af86d/0x4af889 |

0x4af292 后先有十一个 nop 填充，0x4af2a0 以 mov eax,[esp+0x18]、sub esp,0x20 及 push esi/edi 建立新栈帧，0x4af32d 以 ret 0x2c 结束。0x4af292 的 ret 0x38 是一条真实函数结束，四个写点全部位于此边界之后，无一落在 0x4aed70 函数体内。

## 四个写点归因

| 写点 | 指令 | 所属函数入口 | 函数内入口可达 | 可到 ret | 最近源定义 | 写 0 | R504 A 卡对照 |
|---|---|---|---|---|---|---|---|
| 0x4af2eb | mov [esp+0x14],edx | 0x4af2a0 | 是 | 是，3 块 CFG 访问 1 块 | 0x4af2e8 mov edx,[ecx+0xc]，距离 1，栈或内存装入 | 否 | edx 一致 |
| 0x4af843 | mov [esp+0x14],0 | 0x4af800 | 是 | 是，16 块 CFG 访问 12 块 | 立即数 | 是 | 0 一致 |
| 0x4af86d | mov [esp+0x14],0 | 0x4af800 | 是 | 是，16 块 CFG 访问 7 块 | 立即数 | 是 | 0 一致 |
| 0x4af889 | mov [esp+0x14],ebx | 0x4af800 | 是 | 是，16 块 CFG 访问 7 块 | 0x4af87b mov ebx,[esp+0x10]，距离 6，栈装入 | 否 | ebx 一致 |

更早来源：0x4af2eb 的 edx 在 0x4af2e8 取自 [ecx+0xc]，而 ecx 在 0x4af2d9 来自 [esp+0x30]，再往前 0x4af2ab 有 mov edi,ecx；0x4af2e1 还有 mov edx,[ecx+8] 是上一条 edx 定义。0x4af889 的 ebx 在 0x4af87b 取自 [esp+0x10]，更早在 0x4af817 有 mov ebx,eax（E8 0x55aa60 的返回），但 0x4af87b 是路径上更近的重写。0x4af86d 位于失败分支 call 0x4b4d60 之后并跳到 0x4af88d，0x4af843 位于另一分支；0x4af877 读取 [esp+0x14] 后由 0x4af889 覆盖为 ebx，随后 0x4af89f/0x4af8ad 再读取该槽，说明这是 0x4af800 内部的临时接口指针槽，与 0x4af26e 的 this 槽不是同一个栈帧。

## 虚表三件套归因

| 函数入口 | 三处写点 | esi 最近定义 | 三件套 | 入站 E8 |
|---|---|---|---|---|
| 0x4af540 | 0x4af5c2 / 0x4af5c8 / 0x4af5cf | 0x4af541 mov esi,ecx，距离 36 至 38 | 完整，0x7e7f7c/0x7e7eb0/0x7e7e8c | 0 |
| 0x4af5e0 | 0x4af5e3 / 0x4af5e9 / 0x4af5f0 | 0x4af5e1 mov esi,ecx，距离 1 至 3 | 完整 | 0 |
| 0x4af780 | 0x4af7a3 / 0x4af7a9 / 0x4af7b0 | 0x4af78b mov esi,[esp+0x14]，距离 3 至 5，再往前 0x4af782 mov esi,[esp+0xc] | 完整 | 0 |

九个站点按三个函数各三处分布，均写 [esi]、[esi+4]、[esi+0x18]，正好是对象首槽、第二虚表槽与偏移 0x18 槽。0x4af540 是构造初始化，结尾 mov eax,esi 返回对象；0x4af5e0 也是构造初始化，结尾调用 0x55a6f0 并 mov ecx,esi；0x4af780 先 call 0x55aac0，成功路径写三件套后再调用 [edi+0xc] 并可能写 0 到 [esi]。三函数均无直接 E8 入站，说明调用方为间接调用或从本区间外通过指针表进入。

## 入站与回流统计

- 全 .text 对 23 个函数入口的直接 E8 入站合计 13，全部指向 0x4af2a0；逐站点为 0x46b248、0x4b85eb、0x4b8984、0x4b89f5、0x4b8e1b、0x4b9832、0x4b998e、0x707235、0x707432、0x749d6e 等 13 处。
- 0x4af540、0x4af5e0、0x4af780、0x4af800 四个关注函数直接 E8 入站均为 0，字节复核同为 0。
- 从 0x4aed70..0x4af292 区间到这些函数的直接 E8 入站为 0。
- 从这四个函数及 0x4af2a0 函数体内 E8/E9 指向 0x4aed70..0x4af292 区间的直接边为 0，回边列表为空。
- 四个写点分属 2 个函数，九个虚表写点分属 3 个函数，完整三件套函数 3 个，可静态直接连回 0x4aed70 调用者的函数 0 个。

## 假设判定

- H1 同函数不同分支：否。0x4af292 精确为 ret 0x38 且 0x4af295..0x4af29f 全为 nop；ret 前无到 ret 后的直接边，ret 后函数各有独立 prologue 与 ret。
- H2 独立后续函数：是。四个写点分属 0x4af2a0 与 0x4af800 两个独立函数，均可从自身入口到达自身 ret，且没有任何直接边回到 0x4aed70 区间。
- H3 构造或析构辅助函数：部分成立但未被静态入站证据支持。三处虚表写入确实形成三个完整三件套，形态符合构造或虚表初始化；但四个函数直接 E8 入站为 0，没有证据能把对象回流到 0x4aed70 的调用者帧。
- H4 静态不可判定：对本卡的直接边口径不成立，因为已确定独立边界与零回边；但对间接调用和跳转表路径仍保留不可判定性。

结论：采用 H2，H3 作为形态描述保留。四个写点属于 0x4af292 ret 0x38 之后的独立函数，静态上与 0x4aed70 的 0x4af26e 栈槽链无关；九处 0x7e7f7c/0x7e7eb0/0x7e7e8c 写入分属三个构造型函数，各自写完整对象首槽三件套，但无直接静态证据把它们连回 0x4aed70 的调用者。

## 与 R504 A 卡逐项对照

- 四写点地址与源逐项一致：0x4af2eb edx、0x4af843 0、0x4af86d 0、0x4af889 ebx。
- R504 A 卡把这四点归为区间外不可达；本卡补齐了归属函数、函数内 CFG 可达性、最近源定义与跨函数回边检查。
- R504 A 卡把九处 0x7e7f7c 簇写点标为区间外不可判定；本卡确认它们分属三个函数且每个函数都写完整三件套，但直接 E8 入站均为 0，跨函数连回仍缺证据。
- 字节锚点七处全部一致，E8 入站总数 13 与 A 卡口径兼容。

## 仍缺证据

- 0x4af540、0x4af5e0、0x4af780 的间接调用者来源，以及这些函数返回的对象是否进入 0x4aed70 的调用者帧。
- 0x4af2a0 的 13 个直接调用者在运行期传入的 this 对象类型。
- 0x4af889 的 ebx 在 0x4af89f/0x4af8ad 处继续使用时是否真正指向接口指针，需 win-main 节点动态注入采样。

产物：forensic.py、evidence.json、raw_results.json、run_output.txt、summary.md。未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。
