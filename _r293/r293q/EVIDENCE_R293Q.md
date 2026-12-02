# R293Q 静态本体证据：CCINIClass +0x38 字段身份与 0x7eed20 RTTI 链

## A 两问与判据
问题一：CCINIClass 构造 0x5d5b60 与惰性初始化 0x5d67b0 中，+0x38 究竟是第二个多态 vptr，还是成员对象指针字段。判据为两函数体内逐指令内存操作数普查、四处 +0x38 dword store 的源操作数、三处 slot-0 vtable 立即数写入、惰性判空链，以及析构 0x5d5d20 中经 +0x38 所值发起的间接虚调用。
问题二：写入新对象偏移 0 的 0x7eed20 是哪一个 RTTI 类，是否与 CCINIClass 的容器成员有关。判据为 0x7eed14..0x7eed3c 原始字节、COL/TD/name 解码、symbols.json 中 vtable_va 与 vfuncs 的精确匹配，以及 0x7eed20 与 0x7eed40 的边界。

## B 核心实测
EXE SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，5 段，insn.tsv=1392706 行升序，symbols.json 988 类。

+0x38 字段：两个函数体（0x5d5b60 至首 ret 0x5d5d1d 共 134 条不含 ret；0x5d67b0 至首 ret 0x5d688d 共 70 条不含 ret）恰有四处 dword store：0x5d5bde 895e38 mov [esi+0x38],ebx、0x5d5c32 897e38 mov [esi+0x38],edi、0x5d681d 895e38 mov [esi+0x38],ebx、0x5d6839 897738 mov [edi+0x38],esi。前两处 ebx 在唯一定义处 xor ebx,ebx，后两处源为分配器返回的寄存器指针；零处用 vtable 立即数写 +0x38。对应 slot-0 vptr install 只有 0x5d5be1 c70660ed7e00（0x7eed60）、0x5d5c23 c707f41a7e00（0x7e1af4）、0x5d6826 c706f41a7e00（0x7e1af4）。lazy guard 实测 0x5d67b7 33db / 0x5d67bd 395f38 / 0x5d67c0 0f85bf000000（rel32=0xbf，目标 0x5d6885），受保护段 58 条含两处 +0x38 store。

+0x38  pointee 的虚析构：0x5d5d59 8b4e38 mov ecx,[esi+0x38]、0x5d5d5c 3bcb cmp ecx,ebx、0x5d5d5e 7406 je 0x5d5d66、0x5d5d60 8b11 mov edx,[ecx]、0x5d5d62 6a01 push 1、0x5d5d64 ff12 call [edx]。这给出比构造函数体内更强的字节证据：+0x38 所指对象首 dword 被当作 vptr 发起一次带 1 个栈参数的虚调用。

0x7eed20 RTTI：原始 dword 0x7eed14=0x3f91df46（不可映射 VA）、0x7eed18=0x83079c（ASCII MultiplayerDialogSettings）、0x7eed1c=0x806f28（COL）、0x7eed20=0x5d8900（slot0）。COL+0xc=0x8307f0（TD），TD+0xc 起 name=?$DynamicVectorClass@PAVMultiplayerGameMode@@@@。symbols.json 中恰有 1 个 vtable_va=0x7eed20 的类 ?$DynamicVectorClass@PAVMultiplayerGameMode@@，七槽 0x5d8900/0x5d8550/0x5d8730/0x5d8110/0x5d87e0/0x5d8140/0x5d8160 与 vfuncs 逐项一致。第 8 dword 0x7eed3c=0x806f58 是相邻 0x7eed40 的 ?$VectorClass@PAVMultiplayerGameMode@@ 的 COL 头，不是第 8 槽；0x7eed24 不是 vtable，其 dword=0x5d8550 是 0x7eed20 的 slot1。

0x5d8713 c70620ed7e00 是唯一把 0x7eed20 写入 [esi]（新对象偏移 0）的站点；调度卡中假设的 0x5d6839 实为 897738 mov [edi+0x38],esi，前提被实测证伪。全 TSV 直接 call 0x7eed20 与 call 0x5d8110 均为 0。

## C 子代理、审计与主会话复算
task 1182 hy4flash-free/exec 申请 80 实跑 28 轮 5.13 分，交付 cardA.py/cardA.txt 40 PASS/0 FAIL，无 OVERTIME；task 1183 同模型申请 80 实跑 50 轮 8.82 分，交付 cardB.py/cardB.txt 46 PASS/0 FAIL，标 OVERTIME。task 1184 deepseek/audit 申请 50 实跑 28 轮 15.95 分标 OVERTIME，交付 audit.txt 150 行 14 CONFIRMED/2 PARTIAL/0 REFUTED、自检 39 PASS/0 FAIL。两条 PARTIAL 均为审计卡提问侧措辞错误：claim 7 假设 0x7eed20 零符号类（实测 1 个），claim 9 把 0x7eed24 写成相邻 vtable（实为 0x7eed40）；cardB 正文写的是正确地址，主会话复算成立。审计额外 F5（析构经 +0x38 虚调用）经主会话逐指令复算成立并纳入证据。
主会话 lead_recalc.py 最终 56 PASS/0 FAIL（含八项析构指令与分支目标复算、五项审计摘要复算、五项格式检查）；首次版本 24/16 的多数 FAIL 源于主会话把卡片摘要中的错写地址/字节当期望值，逐项回读原始 PE/TSV 后订正。所有产物 LF-only、0 CR、0 反引号，无整段 detail，py_compile 通过，无孤儿进程。

## D 边界与未取得
静态可判：+0x38 是 dword 成员指针字段而非第二 vptr install，pointee 首 dword 在析构中被用作 vptr；0x7eed20 为 DynamicVectorClass<MultiplayerGameMode *> 的 RTTI 完整链；0x7eed40 为相邻基类 vtable。未取得：0x5d5c32/0x5d6839 分配器结果地址与运行期对象动态类型、0x4741f0 的实参语义、125 处全局 [reg+0x38] 间接调用是否经过本成员、0x58 运行期字节数含义、源码级字段名，须 win-main 动态取证。门禁 C16b 12 节未钉（check_disc exit 1 唯一 FAIL，消息写 8 个 id），台账 F24/F29/F23/F35 仍待裁定，本轮未触碰。
