# R267 卡 A 执行报告：音频子系统启动期对象图普查

产物路径：_r267/work_A/graph_A.txt
执行角色：R17 子代理 exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free
graph_A.txt SHA256（payload）：05892727606c0df5f84dd04b7805a26d0f51aa75ff30d0cdbc9cc8822853e055

输入（均来自卡面允许的输入，未重新生成全量反汇编）：
    输入反汇编：_r265/work_A/full_text.asm
        行数 1401556，字节 69543320，sha256 5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70
        可解析指令行 1238277（长指令续行并入上一指令的 bytes，不计为独立指令）
    二进制：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

函数入口定界规则（可复算一行说明）：从站点地址向前回溯，遇 ret/ret imm16/retf 或 jmp（尾跳）指令，或遇连续不少于 2 条的 90(nop)/cc(int3) 填充段，其后第一条可反汇编指令即函数入口；实现为正向状态机，遇上述边界置 cur 为空，下一条指令地址赋 cur。原文见 graph_A.txt 中 FUNCTION_ENTRY_RULE 行。

判定口径：目的操作数为绝对地址 ds:0xNN 的 mov/inc/dec/add/or 等记 W；源操作数为绝对地址 ds:0xNN 的 mov/cmp/test 记 R；绝对 VA 仅作为 push 立即数或比较常量、不构成内存操作数时记 O。

## 1. 七个目标槽的 W/R/O 计数与站点

1.1 槽 0x87e724：W=2，R=2，O=0，合计 4。
    W：0x406cef（mov ds:0x87e724,eax，bytes a3 24 e7 87 00），0x406d84（mov DWORD PTR ds:0x87e724,esi，bytes 89 35 24 e7 87 00）。
    R：0x406cfd（mov edx,DWORD PTR ds:0x87e724，bytes 8b 15 24 e7 87 00），0x406d75（mov ecx,DWORD PTR ds:0x87e724，bytes 8b 0d 24 e7 87 00）。
    O：无。

1.2 槽 0x87e728：W=4，R=14，O=0，合计 18。
    W：0x406c1a，0x406dc5，0x406e33，0x406e6f。
    R：0x406c3a，0x406d03，0x406d40，0x406db6，0x406e60，0x406e80，0x406ea0，0x406eca，0x406ee0，0x406f09，0x406f54，0x406f7c，0x407000，0x407010。
    O：无。
    其中 0x406e6f 是 mov DWORD PTR ds:0x87e728,0x0（bytes c7 05 28 e7 87 00 00），即写 0；0x406c1a 是 mov ds:0x87e728,eax（bytes a3 28 e7 87 00）。

1.3 槽 0x87e72c：W=1，R=0，O=0，合计 1。
    W：0x406d1e（mov DWORD PTR ds:0x87e72c,esi，bytes 89 35 2c e7 87 00）。
    R、O：无。

1.4 槽 0x87e730：W=2，R=2，O=0，合计 4。
    W：0x40702e（inc DWORD PTR ds:0x87e730，bytes ff 05 30 e7 87 00），0x40704a（mov ds:0x87e730,eax，bytes a3 30 e7 87 00）。
    R：0x407020（mov eax,ds:0x87e730，bytes a1 30 e7 87 00），0x407040（同形，bytes a1 30 e7 87 00）。
    O：无。

1.5 槽 0x87e734：W=4，R=1，O=0，合计 5。
    W：0x406cb0，0x406cd4，0x406cdb，0x406d9a。
    R：0x406d8a。
    O：无。

1.6 槽 0x87e738：W=8，R=3，O=0，合计 11。
    W：0x406db0，0x479291，0x479590，0x4795bb，0x4795c2，0x530c70，0x530cda，0x530ce1。
    R：0x406da0，0x479267，0x47927e。
    O：无。

1.7 槽 0x87e73c：W=2，R=4，O=0，合计 6。
    W：0x406b2e（mov DWORD PTR ds:0x87e73c,0x87e2c0，bytes c7 05 3c e7 87 00 c0），0x406c4c（mov ds:0x87e73c,eax）。
    R：0x40978d，0x4097ec，0x40a9cc，0x40aa2b。
    O：无。

七槽合计：W=23，R=26，O=0，站点合计 49。以上每条站点的行号、原始字节、助记符、入口见 graph_A.txt 的 SECTION 1。

## 2. 函数入口归属

按第 1 步站点映射到函数入口（完整 26 个入口见 graph_A.txt SECTION 2），与生命周期相关的关键映射如下：

    入口 0x406b10：0x87e728，0x87e734，0x87e73c
    入口 0x406cb7：0x87e734
    入口 0x406cdb：0x87e724，0x87e728，0x87e72c，0x87e734
    入口 0x406d40：0x87e724，0x87e728，0x87e734，0x87e738
    入口 0x406de0：0x87e728
    入口 0x406e60 / 0x406e80 / 0x406ea0 / 0x406ec0 / 0x406ee0 / 0x406f00 / 0x406f40 / 0x406f70 / 0x407000 / 0x407010：各命中 0x87e728
    入口 0x407020 / 0x407040：各命中 0x87e730
    入口 0x409730 / 0x40a9a0：各命中 0x87e73c
    入口 0x4791f0 / 0x47951c / 0x479597 / 0x4795c2 / 0x530c09 / 0x530c77 / 0x530ce1：各命中 0x87e738

注：0x406cdb 同时被识别为入口（其前一条 0x406cd9 是 jmp 0x406ce1），因此 0x406cb0 与 0x406cd4 归 0x406b10/0x406cb7，而 0x406cdb 自身那条写 0x87e734 归 0x406cdb。这是上述定界规则的机械结果。

## 3. 生命周期表（写点按函数入口聚合，按地址升序）

完整逐条写点与 PREV6 上下文见 graph_A.txt SECTION 3。写入序列：

    0x406b10：0x87e73c(0x406b2e) -> 0x87e728(0x406c1a) -> 0x87e73c(0x406c4c) -> 0x87e734(0x406cb0)
    0x406cb7：0x87e734(0x406cd4)
    0x406cdb：0x87e734(0x406cdb) -> 0x87e724(0x406cef) -> 0x87e72c(0x406d1e)
    0x406d40：0x87e724(0x406d84) -> 0x87e734(0x406d9a) -> 0x87e738(0x406db0) -> 0x87e728(0x406dc5)
    0x406de0：0x87e728(0x406e33)
    0x406e60：0x87e728(0x406e6f，写 0)
    0x407020：0x87e730(0x40702e，自增)
    0x407040：0x87e730(0x40704a，回写 eax)
    0x4791f0：0x87e738(0x479291)
    0x47951c：0x87e738(0x479590)
    0x479597：0x87e738(0x4795bb)
    0x4795c2：0x87e738(0x4795c2)
    0x530c09：0x87e738(0x530c70)
    0x530c77：0x87e738(0x530cda)
    0x530ce1：0x87e738(0x530ce1)

卡面点名项的机械回答（只报实测，命名均带证据句）：

(a) 把 0x87e728 写成非零的函数：入口 0x406b10，以 0x406c1a 处 mov ds:0x87e728,eax（bytes a3 28 e7 87 00，写点）为据；该函数在 0x406c13 call 0x402c70、0x406c18 cmp eax,edi 后写回 eax，属启动期初始化路径。另入口 0x406de0 在 0x406e33 也写 mov ds:0x87e728,eax（同字节模式，前置 0x406e2c call 0x402c70），以 0x406e33 为据，是另一处非零写入点；不排除语义上也是初始化分支，此处只记为实测非零写入。

(b) 把 0x87e728 写 0（清空）的函数：入口 0x406e60，以 0x406e6f 处 mov DWORD PTR ds:0x87e728,0x0（bytes c7 05 28 e7 87 00 00，写点，且此前 0x406e66 test ecx,ecx / 0x406e68 je 0x406e79、0x406e6a call 0x4033c0）为据；全库对该槽仅此一处写 0 指令。

(c) 把 0x87e72c / 0x87e724 / 0x87e734 / 0x87e738 写成非零的函数：
    0x87e72c：以 0x406d1e 处 mov DWORD PTR ds:0x87e72c,esi 为据，唯一写点，归入口 0x406cdb；其前 0x406d09 call 0x403ed0、0x406d0e test eax,eax，esi 在该路径上为 0 或 1（0x406d12 xor esi,esi），一般非零，但写入值来自运行时 esi，不在静态层面断言具体数值。
    0x87e724：以 0x406cef 处 mov ds:0x87e724,eax 为据（入口 0x406cdb），以及 0x406d84 处 mov DWORD PTR ds:0x87e724,esi 为据（入口 0x406d40，写回清零模式：0x406d75 mov ecx,DWORD PTR ds:0x87e724、0x406d7b cmp ecx,esi、0x406d7d je 0x406d8a、0x406d7f call 0x401580 后写 esi）。
    0x87e734：以 0x406cb0 处 mov ds:0x87e734,eax（入口 0x406b10）、0x406cd4 处 mov ds:0x87e734,eax（入口 0x406cb7）、0x406cdb 处 mov DWORD PTR ds:0x87e734,edi（入口 0x406cdb，edi 为零寄存器模式的清零分支）、0x406d9a 处 mov DWORD PTR ds:0x87e734,esi（入口 0x406d40，清零分支）为据。
    0x87e738：以 0x406db0 处 mov DWORD PTR ds:0x87e738,esi（入口 0x406d40，清零分支）为据；后续 0x479291/0x479590/0x4795bb/0x4795c2/0x530c70/0x530cda/0x530ce1 分别归入口 0x4791f0/0x47951c/0x479597/0x4795c2/0x530c09/0x530c77/0x530ce1，写法均为 mov ds:0x87e738,eax 或 mov DWORD PTR ds:0x87e738,ebp，前置模式含 call 0x7c8e17 与 cmp 后跳转，实测属于多条不同函数路径。

0x87e73c：入口 0x406b10 先在 0x406b2e 写入常量 0x87e2c0，后在 0x406c4c 写回 eax；读点位于 0x409730 与 0x40a9a0 两个入口。

## 4. 0x87e730 成对计数假设

两段函数全部指令（逐条，来自 graph_A.txt SECTION 4）：

0x407020..0x407034：
    0x407020  a1 30 e7 87 00       mov eax,ds:0x87e730
    0x407025  85 c0                test eax,eax
    0x407027  75 05                jne 0x40702e
    0x407029  e8 12 39 00 00       call 0x40a940
    0x40702e  ff 05 30 e7 87 00    inc DWORD PTR ds:0x87e730
    0x407034  c3                   ret

0x407040..0x407056：
    0x407040  a1 30 e7 87 00       mov eax,ds:0x87e730
    0x407045  85 c0                test eax,eax
    0x407047  74 0d                je 0x407056
    0x407049  48                   dec eax
    0x40704a  a3 30 e7 87 00       mov ds:0x87e730,eax
    0x40704f  75 05                jne 0x407056
    0x407051  e9 fa 38 00 00       jmp 0x40a950
    0x407056  c3                   ret

全库调用点统计：
    call 0x407020 站点数 2：0x7773d4（入口 0x7773c0），0x7778e9（入口 0x7778a0）。
    call 0x407040 站点数 1：0x77742d（入口 0x777420）。
    共同调用者入口：空（COMMON_CALLER_ENTRIES 为空）。

0x40a940 全部指令：
    0x40a940  a1 a0 e8 87 00    mov eax,ds:0x87e8a0
    0x40a945  85 c0             test eax,eax
    0x40a947  74 06             je 0x40a94f
    0x40a949  8b 08             mov ecx,DWORD PTR [eax]
    0x40a94b  50                push eax
    0x40a94c  ff 51 48          call DWORD PTR [ecx+0x48]
    0x40a94f  c3                ret

0x40a950 全部指令：
    0x40a950  51                push ecx
    0x40a951  a1 a0 e8 87 00    mov eax,ds:0x87e8a0
    0x40a956  85 c0             test eax,eax
    0x40a958  74 35             je 0x40a98f
    0x40a95a  8b 08             mov ecx,DWORD PTR [eax]
    0x40a95c  8d 54 24 00       lea edx,[esp+0x0]
    0x40a960  52                push edx
    0x40a961  50                push eax
    0x40a962  ff 51 24          call DWORD PTR [ecx+0x24]
    0x40a965  f6 44 24 00 02    test BYTE PTR [esp+0x0],0x2
    0x40a96a  74 0b             je 0x40a977
    0x40a96c  a1 a0 e8 87 00    mov eax,ds:0x87e8a0
    0x40a971  50                push eax
    0x40a972  8b 08             mov ecx,DWORD PTR [eax]
    0x40a974  ff 51 50          call DWORD PTR [ecx+0x50]
    0x40a977  f6 44 24 00 01    test BYTE PTR [esp+0x0],0x1
    0x40a97c  75 11             jne 0x40a98f
    0x40a97e  a1 a0 e8 87 00    mov eax,ds:0x87e8a0
    0x40a983  6a 01             push 0x1
    0x40a985  6a 00             push 0x0
    0x40a987  6a 00             push 0x0
    0x40a989  8b 10             mov edx,DWORD PTR [eax]
    0x40a98b  50                push eax
    0x40a98c  ff 52 30          call DWORD PTR [edx+0x30]
    0x40a98f  59                pop ecx
    0x40a990  c3                ret

对“0x87e730 是一对进入/退出计数”候选解释的机械裁决：读写点部分支持“成对计数”机制（0x407020 为读-判零-首次调用 0x40a940-自增，0x407040 为读-判零-自减-归零时尾跳 0x40a950，二者都直接读写 0x87e730，且字节形式 a1/ff 05/a3 明确）；但“进入/退出在同一函数内成对”不被调用点支持：两函数调用者入口集合不相交（0x7773c0、0x7778a0 对 0x777420），共同调用者为空。因此结论是：计数对机制成立，进入/退出由不同调用者触发，非同一函数内严格配对。此处不做更强的语义命名。

## 5. 相邻性反控（七槽整体 +0x1000）

    0x87f724：W=0 R=0 O=0，合计 0
    0x87f728：W=1 R=0 O=0，合计 1，W 站点 0x40c60c
    0x87f72c：W=0 R=0 O=0，合计 0
    0x87f730：W=1 R=0 O=0，合计 1，W 站点 0x40c5ec
    0x87f734：W=0 R=0 O=0，合计 0
    0x87f738：W=1 R=0 O=0，合计 1，W 站点 0x40c76f
    0x87f73c：W=1 R=0 O=0，合计 1，W 站点 0x40c774

据实登记：+0x1000 处并非零引用，有 4 个真实写入站点（0x40c5ec、0x40c60c、0x40c76f、0x40c774），分布在四个偶数槽上；这是负控读出的实际数据，不解释为失败，也不据此推断目标槽语义。

## 6. 正控（objdump 独立复算，证明第 1 步未漏检）

命令：
    i686-w64-mingw32-objdump -d --start-address=0x406b10 --stop-address=0x406dcc ra2bench/gamemd.exe

结果：退出码 0，反汇编输出 186 行，stderr 为空。片段（AT&T 语法，objdump 原文）：

    0x406cb0  [a3 34 e7 87 00]      mov %eax,0x87e734
    0x406cd4  [a3 34 e7 87 00]      mov %eax,0x87e734
    0x406cdb  [89 3d 34 e7 87 00]   mov %edi,0x87e734
    0x406cef  [a3 24 e7 87 00]      mov %eax,0x87e724
    0x406cfd  [8b 15 24 e7 87 00]   mov 0x87e724,%edx
    0x406d75  [8b 0d 24 e7 87 00]   mov 0x87e724,%ecx
    0x406d84  [89 35 24 e7 87 00]   mov %esi,0x87e724
    0x406d8a  [8b 0d 34 e7 87 00]   mov 0x87e734,%ecx
    0x406d9a  [89 35 34 e7 87 00]   mov %esi,0x87e734

交叉校验（按操作数位置将 AT&T 语法适配为 W/R 口径后比较）：
    槽 0x87e724：objdump 结果 0x406cef:W 0x406cfd:R 0x406d75:R 0x406d84:W，主脚本结果同，MATCH=True。
    槽 0x87e734：objdump 结果 0x406cb0:W 0x406cd4:W 0x406cdb:W 0x406d8a:R 0x406d9a:W，主脚本结果同，MATCH=True。

两槽地址集合与 W/R 类别完全一致，说明第 1 步脚本在该区间未漏检、未误分类。注：首次独立校验曾因 objdump 输出为 AT&T 语法（mov %eax,0x87e734）而把目标 VA 误记为 O，已按操作数位置适配语法后重跑，最终 MATCH=True。

## 7. 尺寸/邻接（0x87e700..0x87e780 区间四字节对齐引用）

被引用的对齐地址（冒号后为引用次数）：
    0x87e720:4  0x87e724:4  0x87e728:18 0x87e72c:1  0x87e730:4
    0x87e734:5  0x87e738:11 0x87e73c:6  0x87e740:10 0x87e744:9
    0x87e748:9  0x87e74c:5  0x87e750:16 0x87e754:6  0x87e758:31
    0x87e75c:3  0x87e760:2  0x87e764:2  0x87e770:3  0x87e774:1
    0x87e778:3  0x87e780:6

零引用对齐地址：
    0x87e700，0x87e704，0x87e708，0x87e70c，0x87e710，0x87e714，0x87e718，0x87e71c，
    0x87e768，0x87e76c，0x87e77c

七个槽 0x87e724..0x87e73c 的引用计数依次为 4、18、1、4、5、11、6，连续无零引用，即槽区间内部无空洞。区间内可见的空洞位置：0x87e700..0x87e71c（八个对齐地址，均在七槽之前），以及 0x87e768、0x87e76c、0x87e77c（三个对齐地址，在 0x87e758 槽表尾之后）。0x87e760/0x87e764 有引用（各 2），0x87e770/0x87e774/0x87e778/0x87e780 有引用；因此 0x87e73c 与后续槽表之间从 0x87e740 起连续被引用至 0x87e764，空洞出现在 0x87e768 之后。

## 纪律执行与边界

- 全部 1 到 7 项证据由一条 python3 流式扫描命令一次性生成并落盘 graph_A.txt；另有一次正控重跑（修正 AT&T 语法适配），Bash 命令总数在该卡允许范围内。
- 未修改任何既有文件；未触碰 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE；未运行 gamemd.exe；未使用 md.detail=True。
- 首次一次性构建全量指令列表的命令因内存不足被 OOM（exit 137）杀死，未产生任何文件；随后改流式扫描成功，最终产物以最后生成的 graph_A.txt 为准。
- 本产物中未使用反引号字符；代码段均以四空格缩进表示。
