# R291L 证据记录（第 291 轮第六次静态本体推进）

## 一 · 开局两问与判据

问题一：0x5d5d20（共享基类析构代理）的 13 个静态引用站点是否全部构成六 Initializer 工厂类加 Megawealth 的「jmp stub + 标量虚析构」成对结构，还是存在不同类族的其他站点。

判据一：对每站点向前扫描最近 mov dword ptr [ecx|esi], IMM 虚表安装；站点形态按 jmp-stub / call+test[esp+8],1+delete+ret4 / 其他分类；若 13 站全部落入六对且每站恰一安装，H1 成立，否则 H0。

问题二：Megawealth 构造 0x5c93e0 是否有静态直接调用方与可恢复的分配尺寸。

判据二：四通道（insn.tsv 操作数文本、全 PE E8/E9 rel32 解码、全文件 dword、988 类 vfunc 槽）对 0x5c93e0 全零则 H1（静态不可恢复）成立；解剖函数体确认唯一 call 与可用立即数。

## 二 · 实测基准

- EXE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- insn.tsv 1392706 行、地址严格升序。
- symbols.json 988 类、vfunc 条目 13204、vtable_va 条目 954。
- ImageBase 0x400000；PE 五段 .text/.rdata/.data/.rsrc/.detour。

## 三 · 问题一结论 H0（六对 + 一向量循环站点）

13 站点：6 jmp + 7 call，地址 0x5c0e16 / 0x5c0fe9 / 0x5c179a / 0x5c5d26 / 0x5c5e49 / 0x5c6196 / 0x5c61a9 / 0x5c9426 / 0x5c9449 / 0x5ca676 / 0x5cabd9 / 0x5cb3e6 / 0x5cb549，与主会话 recalc 全等。

六对（每对同一虚表常量、同一类族、一 jmp stub 一标量虚析构）：

| 虚表常量 | 类族 | jmp stub | 标量虚析构 call |
|---|---|---|---|
| 0x7ee184 | MultiplayerBattle | 0x5c0e16 | 0x5c0fe9 |
| 0x7ee424 | FreeForAll | 0x5c5d26 | 0x5c5e49 |
| 0x7ee50c | MultiplayerManBattle | 0x5c6196 | 0x5c61a9 |
| 0x7ee5f4 | Megawealth | 0x5c9426 | 0x5c9449 |
| 0x7ee6fc | MultiplayerSiege | 0x5ca676 | 0x5cabd9 |
| 0x7ee814 | UnholyAlliance | 0x5cb3e6 | 0x5cb549 |

每对 jmp stub 形态为 mov dword ptr [ecx], IMM 后直接 e9 到 0x5d5d20；标量虚析构形态为 push esi / mov esi, ecx / mov dword ptr [esi], IMM / e8 0x5d5d20 / test byte [esp+8],1 / call 0x7c8b3d（operator delete）/ ret 4。六对字节与 R291F/R291J 六工厂链一致。

第 13 站 0x5c179a 为 call 形态但不属于上述六对：它位于函数 0x5c163f 到 0x5c17a2（nearest ret back 0x5c163c，fwd 0x5c17a2）内，是一段动态数组的元素析构循环末尾。该循环内三个虚表安装常量 0x7ee3b0 / 0x7e4db8 / 0x7e4db8 / 0x7ee390 分别属 ?$VectorClass@PAVCoopCampaignClass@@、?$VectorClass@H、?$VectorClass@H、?$VectorClass@PAUNodeNameType@@。在 call 0x5d5d20 前 8 字节处 0x5c1775 写 mov dword ptr [edi+0x58], 0x7ee390，随后 0x5c178f mov [edi+0x5c],ebx、0x5c1794 mov byte [edi+0x65],bl、0x5c1797 mov [edi+0x60],ebx，再 call 0x5d5d20 收尾。该站无 test[esp+8],1、无 delete、无 ret 4，且前置 install 不是 Initializer 工厂类虚表。故 H0 成立：12 站成六对，第 13 站为向量元素析构循环内的基类析构代理调用。

反控：错位地址 0x5c0e17 / 0x5c0fea / 0x5c944a 对 0x5d5d20 的引用数均 0；13 站地址唯一。

## 四 · 问题二结论 H1（静态不可恢复）

0x5c93e0 四通道：操作数文本 0（CardB strict=0 loose=0，地址列自身命中 1 不计）、E8/E9 rel32 扫描 92337 个 opcode 命中 0、全 PE dword 命中 0、988 类 vfunc 命中 0。错位 0x5c93e1 / 0x5c93df 四通道全 0。敏感性对照：0x5d5b60 有 7 条 E8/E9 命中；0x5c9440 在 .rdata 有 1 个 dword 且为 Megawealth slot0，证明通道方法有效。

构造函数体 0x5c93e0 到 0x5c9411 共 20 条：唯一 call 是 0x5c9403 call 0x5d5b60（6 栈参数转发）；0x5c9408 mov dword ptr [esi], 0x7ee5f4；0x5c9411 ret 0x18。体内立即数仅 0x18（栈位移/ret 清理）、0x10/0x14（栈位移）、0x5d5b60（call 目标）、0x7ee5f4（虚表），无分配尺寸常量。故调用方对象类型与 new 尺寸静态不可恢复，须 win-main 动态取证；不得从静态字节升格。

## 五 · 子代理与主会话复算

- 卡 1151（task_id 1152，hy4flash-free/exec，申请 80 轮，实跑 12 轮）交付 cardA.py 11857 字节 / cardA.txt 5802 字节，22 项自测 20 PASS / 2 FAIL；两项 FAIL 正是 H1 假设被 H0 否证的自检项，非脚本错误。
- 卡 1152（task_id 1153，hy4flash-free/exec，申请 80 轮，实跑 6 轮）交付 cardB.py 12749 字节 / cardB.txt 6050 字节，25/25 自测 PASS。
- 卡 1153（task_id 1154，deepseek/audit，申请 50 轮）已派发但未回收到输出，判定为审计卡未交付；按 §2.12 规则 D 由主会话用 audit.py 独立只读复算 12/12 PASS 替代，记录在 audit.txt，未虚构 deepseek 轮次。
- 主会话 lead_recalc.py 29/29 PASS（含 EXE sha、insn 行数/升序、13 站地址、6/7 分类、六类族成对、第 13 站向量循环、四通道零、错位对照、敏感性对照、卡面无 CR/反引号）；主会话 audit.py 12/12 PASS（审计替代，含独立性检查）。

## 六 · 边界

静态计数不推断运行时；0x5c179a 的函数语义限于字节形态与虚表常量归属，调用方对象分配点与第 4 参数精确 C++ 类型仍未取得。0x5c93e0 运行期调用落点与 new size 须 win-main 动态派单，t628 静态轮不做动态取证。
