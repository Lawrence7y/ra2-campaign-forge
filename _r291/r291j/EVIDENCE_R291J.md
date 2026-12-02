# R291J 证据：Megawealth 虚表 0x7ee5f4 构造/析构三件套闭合

轮次：R291J（第 291 轮第四次静态本体推进）
开局问题：R291I 留下 0x5c9420 / 0x5c9443 两处 0x7ee5f4 虚表安装点所属函数不明。它们是否与构造 0x5c93e0 构成 Megawealth 的构造/析构三件套？
区分判据：若 0x5c9443 位于带 call 0x5d5d20 + delete 标志判断 + ret 4 的函数体内（标量虚析构形态），0x5c9420 为写虚表后 jmp 0x5d5d20 的无 prologue 尾调用代理，且 slot0 = 0x5c9440，则 H1（三件套）成立；否则 H0。

## 基准实测

| 项 | 实测值 |
|---|---|
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| ImageBase | 0x400000 |
| insn.tsv 行数 | 1392706 |
| 主会话 lead_recalc.py | 26 项检查全 PASS（EXIT=0） |
| 卡 1144（task_id，卡片标 1143）hy4flash-free/exec | 实跑 17/80 轮，cardA.py 229 行 / cardA.txt 313 行，8 项自测全 True |
| 卡 1145（task_id，卡片标 1144）hy4flash-free/exec | 实跑 16/80 轮，cardB.py / cardB.txt 274 行，末行 PASS |
| 卡 1146（audit） | 见 audit.txt（若未交付如实记录） |

## 事实 1：三处安装点的精确归属（PE 字节层）

0x5c93e0 构造函数体：0x5c9403 e858c70000 call 0x5d5b60（共享基类构造）→ 0x5c9408 c706f4e57e00 mov [esi],0x7ee5f4 → 0x5c9411 c21800 ret 0x18。前驱 0x5c93d9 ret、0x5c93da..df nop；后继 0x5c9414..1f nop，函数边界清晰。

0x5c9420：c701f4e57e00 mov [ecx],0x7ee5f4 → 0x5c9426 e9f5c80000 jmp 0x5d5d20。无 prologue、无 ret；最近前驱终止符 0x5c9411 ret 0x18，0x5c9414..1f nop。jmp 相对位移 0xc8f5 解码 = 0x5d5d20（主会话复算 proxy_jmp_target PASS）。这是无静态引用的 dtor 形 stub 的静态形态（审计 A10：它无 rel32 调用者、不在虚表中，称其为 deleting thunk 属静态推断，不作为已证事实）。

0x5c9440：56 push esi（函数入口）→ 0x5c9443 c706f4e57e00 mov [esi],0x7ee5f4 → 0x5c9449 e8d2c80000 call 0x5d5d20 → 0x5c944e f644240801 test byte [esp+8],1 → 0x5c9453 je 0x5c945e → 0x5c9456 e8e2f61f00 call 0x7c8b3d（operator delete）→ 0x5c9461 c20400 ret 4。这是标量虚析构（scalar deleting destructor）的静态形态；按终止符截止，其函数体恰 12 条指令，末条 0x5c9461 ret 4（审计 A9 订正：cardA 的 BODY_INSN_COUNT 41 是 0x60 定长窗口越界，0x5c9470 起属 MultiplayerObserverTeam 的另一函数）。

PE 原始 hex dump 0x5c9420..0x5c946f 已由主会话与 cardA 双份输出，逐字一致。

## 事实 2：slot0 与共享析构代理的引用闭包

symbols.json 中 Megawealth 唯一命中 vtable_va=007EE5F4，vfuncs[0]=005C9440；PE 0x7ee5f4 首 dword = 0x005c9440，逐字一致。故 0x5c9440 是虚 slot0，静态直接 call 三路扫描（操作数文本 / E8 解码 / 全 PE dword，排除虚表槽自身）均为 0 —— 它只经虚表间接到达，R291I "slot0 直接 call 为 0" 得到解释。

0x5d5d20（共享基类析构代理，入口 c70660ed7e00 mov [esi],0x7eed60 写基类虚表）在 insn.tsv 中共 13 条 call/jmp 引用：6 条 jmp（0x5c0e16 / 0x5c5d26 / 0x5c6196 / 0x5c9426 / 0x5ca676 / 0x5cb3e6）+ 7 条 call（0x5c0fe9 / 0x5c179a / 0x5c5e49 / 0x5c61a9 / 0x5c9449 / 0x5cabd9 / 0x5cb549）。主会话复算 dtor_base_refs_13、jumps_6、calls_7 全 PASS。

0x5c9420 三路直接引用全 0（thunk 本身无直接调用者，符合其仅通过虚表槽到达的静态预期；注意 0x5c9420 不是虚表槽，它是独立函数）。

## 事实 3：虚槽前五项的独立形态检验（cardB）

Megawealth 前五槽 [0x5c9440, 0x5c0e30, 0x5c0e40, 0x5c0e50, 0x5d62c0] 与 symbols.json vfuncs[0:5] 逐字一致。逐槽形态：
- slot0 0x5c9440：call 0x5d5d20 + test [esp+8],1 + ret 4 —— 唯一虚析构形态。
- slot1 0x5c0e30：本体仅 2 条（xor al,al; ret），无 ret 4；cardB 报的 ret 4 偏移 34 实为 slot3 0x5c0e52 的字节（审计 B8/B9 订正：cardB 的 0x30 定长窗口越界）。slot2 0x5c0e40 同理。slot3 0x5c0e50：本体 2 条（mov al,1; ret 4），这是真实的 ret 4。以上均无 call 0x5d5d20。
- slot4 0x5d62c0：真实函数体，无析构形态。
六 Initializer 对照：slot0 均有 ret 4 但 call 0x5d5d20 计数为 0（init_ret4_call5d5d20_count=0），不触发判据重审。故「slot0=虚析构、其余槽=成员函数」成立。

审计（task 1146，deepseek，26 轮，[OVERTIME 10.42min vs 8min]，45 项 PASS 38 / FAIL 4 / UNDETERMINED 3）复算结论：4 项 FAIL 全为定长窗口越界，主会话 9/9 复算成立。cardB 的 off-by-one 负控命名有误：其 refs_at_minus1=1 实际统计「错位地址上恰好存在一条指令行」（如 0x5c943f 是 nop），非「对错位地址的引用计数」；主会话复核错位引用计数全为 0，不影响结论。cardB 的 slot0_plain_member_counterevidence=False 是静态字节形态反证，不参与运行时断言。

## 正反控

- 正控：sha256 / ImageBase / insn.tsv 三源一致；三处虚表安装字节逐字；0x5c9426 jmp 目标解码 = 0x5d5d20；slot0 JSON 与 PE 一致；0x5d5d20 全部 13 引用；六 Initializer 对照不触发重审；主会话 26/26 PASS；cardA 8/8 自测 True。
- 反控：错位地址 0x5c9421 / 0x5c9441 / 0x5d5d21 / 0x5d5d1f 引用计数全 0；0x5c9420 / 0x5c9440 三路直接 call 全 0（排除虚表槽自身）；Initializer slot0 无 call 0x5d5d20；cardA/cardB 输出无反引号。

## 证据分层与未取得

直接字节证据：入口字节、虚表写入、call/jmp 目标与相对位移、delete 标志分支、ret 4、slot0 JSON 一致性、13 条引用闭包。
静态推断（非运行时事实）：把上述形态命名为 scalar deleting destructor / deleting thunk / 配对构造 —— 依据字节与控制流，未经运行时观察。
未取得：① 0x5c93e0 调用方对象类型、new size、运行期虚调用落点；② 第 4 参数精确 C++ 类型与运行期值；③ 其余 12 个 0x5d5d20 引用站点各自所属的 Megawealth/其他类构造析构族归属。
