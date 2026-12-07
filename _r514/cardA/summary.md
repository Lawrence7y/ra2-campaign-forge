# S514-R514-A 取证结论

## 取证范围和校验

只做 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。EXE 为 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x00400000。四个全局 0xb077b0/4/8/c 均落在 .data（文件内不落 raw，符合未初始化 BSS 型全局）。入口 0x69e580 8 字节锚点 83ec7055578bf989 全 .text 命中 1 次。

全 .text 用 64KB 分块 disasm_lite 线性扫描，逐命中开 detail 复核，36 条精确引用全部 detail 验证通过（失败 0）。正控 7 项全部非零且通过，负控（错锚加 1 加 2、deadbeef）全部为 0，三项守恒全部通过。

## 问题 1: 0xb077b0 的 12 处外部写入

全段 17 处引用中，写 12、读 5。12 处写入分属 9 个不同函数入口，逐条如下：

- 0x69e144 (func 0x69e100) eax <- [esi+0x18] pointer
- 0x69e1d4 (func 0x69e180) eax <- [esi+0x18] pointer
- 0x69e1fc (func 0x69e180) ebx 来源未还原 unknown
- 0x69e205 (func 0x69e205) ebx 来源未还原 unknown
- 0x69e25d (func 0x69e213) eax <- [esi+0x18] pointer
- 0x69e2dc (func 0x69e213) eax <- [esi+0x18] pointer
- 0x69e375 (func 0x69e318) eax <- [esi+0x18] pointer
- 0x69e3f2 (func 0x69e318) eax <- [esi+0x18] pointer
- 0x69e4bf (func 0x69e430) esi 来源未还原 unknown
- 0x69e553 (func 0x69e500) eax <- [esi+0x18] pointer
- 0x69e67a (func 0x69e5c5) edx <- [esi+0x18] pointer
- 0x69e978 (func 0x69e935) eax <- [esi+0x18] pointer

来源分类统计 pointer 9、unknown 3，总数守恒 12。9 个函数中，0x69e180/0x69e213/0x69e318 各含 2 处写入，其余 6 个函数各 1 处。9 处可还原写入全部来自对象字段 [esi+0x18]，形态一致，符合统一对象指针回写链首；另有 3 处 ebx/esi 来源在 12 条指令静态窗口内未还原，需要 win-main 动态确认其运行期对象身份。

## 问题 2: 0xb077b4 在函数体 0x69e580..0x69e735 的 5 处引用

按函数入口归属，5 处引用为：

- 0x69e5b5 mov eax, [0xb077b4] 读
- 0x69e5ee mov eax, [0xb077b4] 读
- 0x69e614 mov [0xb077b4], eax 写
- 0x69e6a6 mov [0xb077b4], eax 写
- 0x69e6c2 mov eax, [0xb077b4] 读

极性为读 3、写 2。同窗口还存在 0xb077b8 的写 0x69e607、读 0x69e61e（cmp [b077b8],ebx）配合 0x69e624 jge 构成上界判断，0x69e6ab 再写 ebx；0xb077bc 读 0x69e5a9，写 0x69e6cc（ecx）和 0x69e706（ebp）；0xb077b0 写 0x69e67a（edx <- [esi+0x18]）。四个全局在同一函数体内形成读-写-比较-分支的组合，0xb077b4 更像表基/游标状态槽，而非单纯链表头。

## 问题 3: 0x69e6cc 与 0x69e706 能否区分表基更新与错误状态标记

调度卡原文称这两处写 0xb077b4；逐字节反汇编实测两处均写 0xb077bc：

- 0x69e6cc 字节 890dbc77b000，mov [0xb077bc], ecx，ecx <- [edi+0x14]
- 0x69e706 字节 892dbc77b000，mov [0xb077bc], ebp

0x69e6cc 之前的关键分支：0x69e6b3 cmp eax,ebp（此时 ebp 已被 0x69e6b1 xor ebp,ebp 清零），0x69e6b5 je 0x69e6c7 跳过一段 push/call 错误处理，落入 0x69e6c7 mov ecx,[edi+0x14] 再写 0xb077bc。0x69e706 处于前一条 ret（0x69e701）之后的新入口块，写帧指针 ebp，随后写日志字符串 0x7e16b0 并以 xor eax,eax 返回。两条路径在条件、写入来源和后续行为上均相反，静态上可区分：0x69e6cc 是成功分支的表基/对象字段更新，0x69e706 是失败分支的错误状态标记。但调度卡所指的写入对象是 0xb077bc 而非 0xb077b4；0xb077b4 在成功路径上只读于 0x69e6c2，并在 0x69e6a6 写 eax。

## 判定表

- H1 单一链表 head：不支持。12 处写入散布 9 个函数，且 3 处来源未能归为对象指针，不满足全部为同一链表头回写的条件。
- H2 多角色复用：支持。多函数、多来源（含 3 处未还原寄存器）明确否证唯一写入点假设。
- H3 成功失败状态机：支持。ecx=[edi+0x14] 与 ebp 在 je 的相反分支写入同一全局，且周边 0xb077b4/8/c 读写组合相反；但写入目标是 0xb077bc，与调度卡表述有偏差。
- H4 静态不可判：部分支持。3 处写入来源、跨函数运行期对象身份无法静态定性，仍需 win-main 动态证据。

## 仍缺的 win-main 动态证据

确认 3 处 ebx/esi 写入的运行期对象身份；确认 9 个函数里 [esi+0x18] 是否同一对象类；确认 0x69e6b5 分支条件在真实场景下的成功/失败语义及 0xb077bc 的业务含义。

## 产物

forensic.py、raw_results.json、evidence.json、summary.md、forensic_run.log 均位于 _r514/cardA/。本轮未修改 EXE、FACT_INDEX、check_disc.py 或任何判据，未触碰共享台账与锁文件。
