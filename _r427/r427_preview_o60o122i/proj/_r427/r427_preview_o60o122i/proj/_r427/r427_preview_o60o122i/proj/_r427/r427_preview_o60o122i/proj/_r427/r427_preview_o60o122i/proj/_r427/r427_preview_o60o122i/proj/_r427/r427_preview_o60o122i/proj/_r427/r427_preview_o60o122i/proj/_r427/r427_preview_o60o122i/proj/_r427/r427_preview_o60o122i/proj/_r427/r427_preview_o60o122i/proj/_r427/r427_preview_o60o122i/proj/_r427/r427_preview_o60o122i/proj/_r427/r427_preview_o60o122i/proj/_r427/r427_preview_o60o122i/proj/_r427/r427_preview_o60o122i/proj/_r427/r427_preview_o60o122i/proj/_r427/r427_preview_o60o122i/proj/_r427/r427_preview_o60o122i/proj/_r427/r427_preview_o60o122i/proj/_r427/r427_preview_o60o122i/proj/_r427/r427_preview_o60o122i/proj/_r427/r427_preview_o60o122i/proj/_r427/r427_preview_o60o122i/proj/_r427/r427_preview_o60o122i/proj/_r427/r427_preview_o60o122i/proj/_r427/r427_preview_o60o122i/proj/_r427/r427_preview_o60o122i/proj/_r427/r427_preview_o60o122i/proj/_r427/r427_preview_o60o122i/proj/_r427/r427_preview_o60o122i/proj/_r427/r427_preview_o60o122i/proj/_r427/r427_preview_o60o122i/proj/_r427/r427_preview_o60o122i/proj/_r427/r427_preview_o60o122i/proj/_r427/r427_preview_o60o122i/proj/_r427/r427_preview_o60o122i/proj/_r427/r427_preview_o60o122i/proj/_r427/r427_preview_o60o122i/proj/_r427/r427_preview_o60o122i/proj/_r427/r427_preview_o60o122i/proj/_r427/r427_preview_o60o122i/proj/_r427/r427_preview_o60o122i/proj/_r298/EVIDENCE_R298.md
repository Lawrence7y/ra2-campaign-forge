# R298 静态本体证据：0x5c5990 虚表槽归属与四全局容器初始化参数语义

## 问题与判据

本轮两个游戏代码问题。Q1：0x5c5990 是否为虚表 0x7ee3b0 的分派槽，析构器内写的 0x7ee3b0 与它自己的入口是否同一虚表族。判别观察：若 PE 中 0x7ee3b0 映像含 0x005c5990 指针则支持，否则证伪。Q2：0x5d5f30 与 0x5d6130 是否属于同一容器生命周期族，0x5d86d0 的栈参是元素数还是回调指针。判别观察：四写簇齐全且有 call 入边支持同族；栈参被存入 [esi+8] 且参与 shl/分配调用则为元素数，若为回调则被 call 或存函数指针。全静态，未启动游戏。

## Q1 H1 被否证，H2 成立（跨虚表对象模型）

- PE SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；corpus SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1,392,706 行。
- 原始 PE 字面量 dword 90 59 5c 00（0x005c5990）全文件仅 1 处：.rdata 文件偏移 0x3ee350、VA 0x7ee350，比 0x7ee3b0 映像起点早 0x60 字节（0x7ee350 在 0x7ee3b0 之前 0x60）。0x7ee3b0 的 24 dword 96 字节映像中无 0x005c5990、无落入 0x5c5990..0x5c59d6 的指针，其 slot0 为 0x005c5940。
- corpus 含 5c5990 的文本行恰好 1 条（corpus 第 636816 行，即 0x5c5990 指令自身）；E8/E9 直接入边 0，push 立即数 0。
- 0x7ee3b0 立即数写入共 4 处：0x5c16e9、0x5c5946、0x5c5996、0x5c5a98，字节均 c706b0e37e00，写 [esi] 偏移 0。
- 结论：0x5c5990 是 vtable 0x7ee350 的 slot0 析构函数，而析构器内部把 0x7ee3b0 写入 [esi]，是另一张虚表（兄弟类或子类），不是同一镜像。H1「0x7ee3b0 分派槽」否证，H2「跨虚表对象模型，0x5c5990 属 0x7ee350 族」成立。不推断运行期对象身份。

## Q2 容器入口族与 0x5d86d0 参数语义（H1 成立，附审计口径订正）

- 0x5d5f30 与 0x5d6130 各有四全局簇引用（窗口内 8 与 6 条），0x5d5f30 有 16 条直接 call 入边，0x5d6130 有 1 条直接 call 入边，二者均为真入口。
- 计入口径订正：0x5d5f62 与 0x5d617c 均以 ecx=0xabfda0 调用 0x5d89f0，该 callee 在 0x5d89fb 执行 895604 mov [esi+4],edx（edx=0 于 0x5d89f7 xor edx,edx），即写 0xabfda4=0。将 callee 写入计入后，两入口的四写顺序与三个已证入口 0x5d5ac0/0x5d5e10/0x5d5ed0 完全一致（count→vt→reserve→capacity）。cardB「顺序不同」仅反映「只统计直接写」的口径，deepseek 审计 #1414 反驳成立，主会话已复算确认。
- 0x5d86d0 窗口：0x5d86d0 mov eax,[esp+4]；0x5d86e0 mov [esi+8],eax；0x5d86eb mov [esi],0x7eed40；0x5d86f1 je 0x5d8713；0x5d86f3 mov ecx,[esp+0xc]；若 ecx 非零则 0x5d86fb mov [esi+4],ecx；若为零则 0x5d8700 shl eax,2 / 0x5d8704 call 0x7c8e17 / 0x5d870c mov [esi+4],eax；最终 0x5d8713 mov [esi],0x7eed20 / 0x5d8719 mov [esi+0x14],0xa / 0x5d8720 mov [esi+0x10],0。
- 分支订正：分配路径进入条件是 arg1 非零且 arg2 为零；arg1 为零时 0x5d86f1 直接跳到 0x5d8713，不调用分配器。cardA/cardB 的「when zero」措辞不精确，审计 #1414 与复算一致。
- 0x5d7ce0 在 0x5d7cf7 与 0x5d7cfb 各 push 0，0x5d7d03 mov ecx,0xabfda0，0x5d7d08 call 0x5d86d0，即空容器初始化（arg1=0,arg2=0）。随后的 0x5d7d0d push 0x5d5b20 属于 0x5d7d12 call 0x7c978a，是另一个函数的回调注册，不是 0x5d86d0 的参数。0x5d86d0 以 ret 8 结束，证实恰好消耗两个栈参。

## 子代理与主会话复算

- free 执行卡 #1412（S1053）18 轮 189 秒无 OVERTIME，交付 _r298/a/cardA.py 与 cardA.txt，结论 H1 否证；#1413（S1054）32 轮 227 秒无 OVERTIME，交付 _r298/b/cardB.py 与 cardB.txt，结论容器族与栈参语义。
- deepseek 审计卡 #1414（S1055）35 轮 532 秒，OVERTIME 0.87 分钟，交付 _r298/audit/audit.py、audit.txt、AUDIT_R298.md，8 项结论 7 PASS / 1 REFUTED（B3），13/13 自测 PASS。
- 主会话独立脚本 _r298/lead/lead_recalc_r298.py 首轮 25/25 PASS，另以 corpus 逐行复算确认 B3 反驳与 B1 分支订正。审计结论已由主会话复算后才采信（规则 D）。
- 门禁 check_disc.py 现态 exit 1、2 FAIL（C16 348/350、C16b 30 unpinned），本轮不回填；FACT_INDEX V657 不回退。运行期对象身份与容器值留 win-main，无游戏启动、无孤儿进程。
