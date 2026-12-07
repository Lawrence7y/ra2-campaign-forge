# S515-R515-A 取证结论

## 取证范围与校验

只做 t628 本机静态取证，未启动 gamemd.exe，未做动态注入。EXE 为 ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size 4825360，ImageBase 0x00400000。四个全局 0xb077b0/4/8/c 均落在 .data，无 raw 字节。入口 0x69e580 的 8 字节锚点 83ec7055578bf989 在 .text 中命中 1 次。

全 .text 用 64KB 分块 disasm_lite 线性扫描，逐命中开 detail 复核，36 条精确引用全部通过（失败 0）。全局引用合计 36，极性为 0xb077b0 写 12 读 5、0xb077b4 写 4 读 5、0xb077b8 写 4 读 1、0xb077bc 写 4 读 1。正控 7 项全部非零且通过，负控错锚加 1、加 2、deadbeef 全部为 0，三项守恒全部通过。

## 问题 1：三处未还原写入的最后定义

在调度卡给定的函数入口窗口内，逐条向前回溯最多 24 条指令，结果如下：

- 0x69e1fc（func 0x69e180，写 ebx）：24 条指令窗口内未找到 ebx 的最后定义。窗口末段为 0x69e1e0 push eax、0x69e1e1 call 0x7c93e8、0x69e1ec push esi、0x69e1ed call 0x7c8b3d、0x69e1f5 cmp edi,ebx、0x69e1f7 mov esi,edi、0x69e1f9 jne 0x69e18f、0x69e1fb pop edi；ebx 在这些调用与循环回边之前的更早位置定义，属跨基本块循环携带值，窗口内不可静态还原。来源类别 unknown。
- 0x69e205（func 0x69e205，写 ebx）：最后定义为 0x69e203 字节 5b，pop ebx，距写入点 1 条指令，来源为栈上保存的 ebx。按类别判为 frame_register 或栈恢复值，不是 [esi+0x18] 对象字段。该地址在 0x69e1fc 与 0x69e205 紧邻的尾部函数中，pop ebx 紧跟 pop esi 与 ret，属于前一函数 epilogue 的寄存器恢复，调度卡标注的 func 0x69e205 即写入地址本身。
- 0x69e4bf（func 0x69e430，写 esi）：24 条指令窗口内未找到 esi 的最后定义。窗口末段为 0x69e4a5 mov eax,[b077b0]、0x69e4aa mov [esi+0x18],eax、0x69e4ad mov [esi+0x1c],ebx、0x69e4b0 mov eax,[b077b0]、0x69e4b8 cmp eax,ebx、0x69e4ba je 0x69e4bf、0x69e4bc mov [eax+0x1c],esi；esi 来自更上游的对象指针，在 24 条窗口内只有使用没有定义。来源类别 unknown。

三处分类计数：object_pointer 0，constant 0，count 0，frame_register 1，unknown 2，总数守恒 3。不能把三处都归入与其他 9 处相同的 [esi+0x18] 对象指针回写。

## 问题 2：0xb077bc 两处写入的条件谓词与支配路径

函数体 0x69e580..0x69e735 逐条 detail 反汇编共 16 条跳转指令。两处 0xb077bc 写入的逐条字节与前置路径如下。

成功路径写 0x69e6cc：字节 890dbc77b000，mov [0xb077bc],ecx，源 ecx 来自 0x69e6c7 的 mov ecx,[edi+0x14]。支配该写点的最近条件跳转是 0x69e6b5 的 je 0x69e6c7，字节 7410；其前置 0x69e6b1 为 xor ebp,ebp（33ed），0x69e6b3 为 cmp eax,ebp（3bc5）。支配条件跳转集合共 6 项：0x69e58f、0x69e59e、0x69e5b3、0x69e5db、0x69e5f5、0x69e6b5。完整支配路径为 0x69e6a3 add esp,8、0x69e6a6 mov [b077b4],eax、0x69e6ab mov [b077b8],ebx、0x69e6b1 xor ebp,ebp、0x69e6b3 cmp eax,ebp、0x69e6b5 je 0x69e6c7、0x69e6c2 mov eax,[b077b4]、0x69e6c7 mov ecx,[edi+0x14]、0x69e6ca mov esi,eax、0x69e6cc mov [b077bc],ecx。条件谓词语义为 eax 等于 0 时进入成功路径。

失败路径写 0x69e706：字节 892dbc77b000，mov [0xb077bc],ebp，源 ebp 为此前清零或栈恢复的帧寄存器值。0x69e6b5 的 je 未跳时，走 0x69e6b7 push ebx、0x69e6b8 push eax、0x69e6b9 lea ecx,[esp+0x1c]、0x69e6bd call 0x473b10、0x69e6e2 call 0x43ae50、0x69e6f3 call 0x431b80，随后 0x69e6f8 mov eax,esi、0x69e6fa..0x69e701 依次 pop esi/ebx/edi/ebp 并 ret（c3），再从 0x69e702 lea ecx,[esp+0x64] 进入 0x69e706 写 ebp。支配条件跳转集合共 4 项：0x69e58f、0x69e59e、0x69e5b3、0x69e5db；最近支配门为 0x69e5db，而非 0x69e6b5。这是因为 0x69e706 位于 0x69e701 ret 之后的新入口块，静态支配分析将其视为独立可达块。两条写入路径在条件门、写入源与后续行为上均可静态分离：成功路径写对象字段 [edi+0x14] 并沿 0x69e6cc 继续，失败路径写 ebp 并伴随日志字符串 0x7e16b0、0x7e1668 与最终 xor eax,eax 返回 0。

两处写入的条件谓词数：成功路径 6 个支配条件跳转加最近门 0x69e6b5，失败路径 4 个支配条件跳转加最近门 0x69e5db；两处写入均由条件分支控制，谓词数合计按支配集合计为 6 与 4。

## 问题 3：0xb077b4/8/c 是否构成表基+上界+错误状态组合

同一函数体内 11 处引用，逐条极性如下：

- 0xb077b4：5 处，读 3 写 2。0x69e5b5 mov eax,[b077b4] 读；0x69e5ee mov eax,[b077b4] 读；0x69e614 mov [b077b4],eax 写；0x69e6a6 mov [b077b4],eax 写；0x69e6c2 mov eax,[b077b4] 读。
- 0xb077b8：3 处，读 1 写 2。0x69e607 mov [b077b8],eax 写；0x69e61e cmp [b077b8],ebx 读；0x69e6ab mov [b077b8],ebx 写。
- 0xb077bc：3 处，读 1 写 2。0x69e5a9 mov eax,[b077bc] 读；0x69e6cc mov [b077bc],ecx 写；0x69e706 mov [b077bc],ebp 写。

0xb077b4 多次被读回并写回，符合表基或游标槽；0xb077b8 在 0x69e61e 以 cmp [b077b8],ebx 配合 0x69e624 jge 构成上界判断，并在 0x69e607 与 0x69e6ab 写入边界值；0xb077bc 以 0x69e6cc 和 0x69e706 分别写成功值与失败值，构成错误状态标记。三者在同一函数体内确实构成表基、上界、错误状态的组合。

## 判定表

- H1 同源对象指针：不支持。三处中 object_pointer 为 0，frame_register 为 1，unknown 为 2，不能归入统一对象指针回写。
- H2 异源状态值：支持。至少 0x69e205 为栈恢复寄存器，0x69e1fc 与 0x69e4bf 在 24 条窗口内不可还原，说明 0xb077b0 是多角色复用槽。
- H3 成功失败状态机：支持。两处写入均指向 0xb077bc，来源分别为 ecx=[edi+0x14] 与 ebp，支配门分别为 0x69e6b5 与 0x69e5db，后续行为相反。
- H4 静态不可判：部分支持。两处来源在 24 条指令窗口内跨基本块或跨函数，仍需 win-main 动态确认其运行期对象身份。

## 仍缺的 win-main 动态证据

确认 0x69e1fc 的 ebx 与 0x69e4bf 的 esi 在真实运行时的对象身份；确认 [edi+0x14] 与 [esi+0x18] 是否同一对象类；确认 je 0x69e6c7 在真实场景下的成功失败语义与 0xb077bc 的业务含义。

## 产物

forensic.py、raw_results.json、evidence.json、forensic_run.log、summary.md 位于 _r515/cardA/。本轮未修改 EXE、FACT_INDEX、check_disc.py 或任何判据，未触碰共享台账与锁文件。
