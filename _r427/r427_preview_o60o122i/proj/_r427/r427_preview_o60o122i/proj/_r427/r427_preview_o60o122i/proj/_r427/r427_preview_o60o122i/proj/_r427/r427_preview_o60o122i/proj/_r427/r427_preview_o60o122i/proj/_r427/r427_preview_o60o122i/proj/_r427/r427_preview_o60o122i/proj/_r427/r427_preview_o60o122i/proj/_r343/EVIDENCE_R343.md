# R343 静态取证收口：CRT 写入全局 0xb78ba8 的双消费者与 0x14 步长记录双体

## 待回答的游戏代码问题与区分观察

问题一：CRT 启动体唯一写入的全局 0xb78ba8 在远端是否有单一游戏代码消费者；问题二：0xb78b98 数组基址配合 0xb78b88 游标的两组 0x14 步长访问是否属于同一个遍历体。区分观察：0xb78ba8 若两读同体且共用下游调用则 H1，否则 H2；0x14 步长两组若同体同序列则 H2，若分处两体、字段序列不同且直调集合不同则 H1。

## 基线与调度

语语料 _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，解析失败 0。PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。开局 CR：R14 1081，台账 337，LEAD_LOCK 137，看板 251 行 CR 0，归档 CR 2952；MEM 1586.5 MB，MAX_SUBAGENTS 上限 3（本轮硬上限），并发派 2 张免费 HY4 卡。

免费 HY4 执行卡 2120（A：0xb78ba8 远端消费者链）与 2121（B：0x14 步长记录双体）均申请 80 轮、provider magpie-anthropic、model work/cn:hy4flash-free，交付 _r343/cardA/result.txt 与 _r343/cardB/result.txt。两卡运行超过 8 分钟预算下限，等待回收中按实际状态记录；如 wait_subagents 报 OVERTIME 将另行补记。主会话独立复算 _r343/lead_recompute.txt，末尾 CORRECTED_ALL_LEAD_ASSERTIONS_PASS=True，规则 D 以该脚本为准。复算中发现首版 E8 rel32 统计误用 int(hexbytes,16) 未按小端解包，已改为 struct.unpack 并重跑；更正后 0x7cf6b1 唯一直调仍为 0x7cd868，与 R342 一致。

## 问题一：0xb78ba8 是命令行字符串指针，两个远端消费者分体

全语料引用 0xb78ba8 恰好 3 行：唯一写 0x7cd89b a3a88bb700（CRT 启动体 0x7cd80f..0x7cd90b 内，紧随 0x7cd896 call 0x7e1288 GetCommandLineA）；两读 0x7d5a77 8b35a88bb700 与 0x7d5ba2 a1a88bb700。裁定 H2：两读分属两个 ret 有界体，且语义分别是引号/空白裁剪器与参数向量构造器。

体 0x7d5a68..0x7d5abf（38 指令，入口直调 0）：0x7d5a77 载入 esi 后，0x7d5a7d mov al,[esi]、0x7d5a83 mov al,[esi+1] 逐字节扫描，0x7d5a7f 与 0x7d5a87 比较 0x22 双引号，0x7d5a8f..0x7d5a9b 把非界字符压栈调 0x7dae25，0x7d5aad 与 0x7d5ab0 比较 0x20 空格并跳过前导空白，0x7d5abc mov eax,esi 返回裁剪后指针。这是典型的命令行 token 边界扫描。

体 0x7d5b79..0x7d5c11（61 指令，入口直调 0）：0x7d5b9c 调 IAT 0x7e11a8 清零 0xb783f8 的 0x104 字节缓冲；0x7d5ba2 载入 eax 后，0x7d5baf cmp byte ptr [eax],bl 判断是否为空串，0x7d5bb3 选择缓冲区或原串到 edi；0x7d5bc0 与 0x7d5bf6 两次调 0x7d5c12 拆分 token，0x7d5bcf 调 0x7c9430 分配参数向量，0x7d5bcb lea eax,[eax+ecx*4] 与 0x7d5bf0 lea eax,[esi+eax*4] 做 4 字节指针步进；0x7d5c02 写 0xb781dc，0x7d5c0a 写 0xb781d8。这是把命令行拆成 argv 风格数组的构造器，而非对象状态消费者。两体入口 0x7d5a68 与 0x7d5b79 在全语料各有且仅有一条 E8 直调，分别来自 CRT 启动体 0x7cd8c6（e89d810000）与 0x7cd8aa（e8ca820000），二者均在 0x7cd80f..0x7cd90b 内；因此这两条远端消费链静态上接回 CRT 启动体，仍不把裁剪器或 argv 构造器判为对象状态。

PE 字节锚点（VA 减 0x400000）：0x7cd89b 文件偏移 0x3cd89b 为 a3a88bb700e821850000a32882b700e8；0x7d5a77 偏移 0x3d5a77 为 8b35a88bb7008a063c2275258a460146；0x7d5ba2 偏移 0x3d5ba2 为 a1a88bb7008935f481b7008bfe381874。伪地址 0x7d5a78 / 0x7d5ba3 的精确 TSV 行与 PE 绝对指针命中均为 0。

## 问题二：0xb78b98 数组的 0x14 步长双体分离

裁定 H1。0x7cfa21/0x7cfa41/0x7cfa5b 位于体 0x7cf7e8..0x7cfb12（263 指令，全语料三条 E8 直调：0x7c9406、0x7d0fd8、0x7d101c）；0x7d02cb/0x7d02e8/0x7d0302 位于体 0x7d02be..0x7d038e（52 指令，E8 直调 0）。两体不同、字段序列不同、0x14 步长条数不同。

大体字段序列：0x7cf817 lea ecx,[ecx+eax+0x144]、0x7cf85f 与 0x7cf91d 对 [eax+esi*4+0x44] 做 and、0x7cf881 与 0x7cf93f 对 [eax+esi*4+0xc4] 位图做 and、0x7cf8c2 设 -0x14 栈槽、0x7cf96b cmp [ebp-0x14],0、0x7cfa30 加 [eax+0xc]、0x7cfa53 or [eax+8]、0x7cfa61 与 0x7cfa71 读 [eax+0x10]、0x7cfa74 dec byte [eax+0x43]、0x7cfa85 and [eax+4],0xfffffffe、0x7cfa8e cmp [eax+8],-1、0x7cfa97 push [eax+0xc]、0x7cfaa1 push [eax+0x10]、0x7cfabd lea eax,[eax+eax*4]、0x7cfacc lea ecx,[ecx+edx-0x14]、0x7cfad1 lea ecx,[eax+0x14]、0x7cfaef sub eax,0x14。0x14 相关 7 条，字段位移访问 101 条。

小体字段序列：0x7d02d9 加 [eax+0xc]、0x7d02fa or [eax+8]、0x7d030b and [eax+ecx*4+0xc4],0、0x7d031b dec byte [eax+0x43]、0x7d032c and [eax+4],0xfffffffe、0x7d0335 cmp [eax+8],-1、0x7d0344 push [eax+0x10]、0x7d0360 lea eax,[eax+eax*4]、0x7d036f lea ecx,[ecx+edx-0x14]、0x7d0374 lea ecx,[eax+0x14]。0x14 相关 2 条，字段位移访问 8 条。大体含 0x44 位图、前导 -0x14 判断与 +0xc 字段压栈，小体没有；两体共同点是 lea eax,[eax+eax*4] 乘 5 后加减 0x14，说明记录步长确为 0x14 字节且当 lea ecx,[eax+0x14] 出现时指向后继槽。大体三条直调已有两条在前轮判为插入侧调用者（0x7c9406、0x7d0fd8），本轮只确认静态边与字段序列，不重复功能定性；小体入口直调 0，其运行期落点留 win-main 动态待办。

PE 字节锚点：0x7cfa21 偏移 0x3cfa21 为 8b0d888bb7008b3d90127e00c1e10f03；0x7d02cb 偏移 0x3d02cb 为 8b0d888bb7006800400000c1e10f0348。伪地址 0x7cfa22 / 0x7d02cc 的精确行与 PE 绝对指针均为 0。

## 正反控与裁定汇总

正控：双哈希一致，语料 1392706 行解析失败 0；0xb78ba8 三引用、一写两读精确复算；五个 PE 字节窗前 5 或 10 字节与 TSV 对应行逐字节一致；两体边界由 ret 界定且入口唯一。负控：四个伪地址精确行与 PE 指针均 0；0xb78ba8 双读不同体，0x14 两组不同体、不同字段序列和不同步长计数；体入口直调 0。

裁定：问题一 H2，0xb78ba8 是 GetCommandLineA 结果的命令行字符串指针，远端两读分属 token 裁剪与 argv 构造两个游戏代码体，二者各自有唯一 E8 直调接回 CRT 启动体，但不是单一对象消费者；问题二 H1，0x14 步长记录数组存在两个结构不同的静态体，大体更接近插入或初始化扫描，小体更接近移除或紧邻槽处理，小体入口动态落点仍待 win-main。主会话复核脚本全部断言 PASS；执行卡自报控制中若有脚本级误报（A 卡 16 字节 PE 窗与 5 字节 TSV 行前缀比对、B 卡伪指令识别口径）不影响本裁定，以 lead_recompute.txt 为准。

未启动 gamemd.exe，未整段 detail 反汇编，未做动态推断，未改门禁或 FACT_INDEX，取证脚本均单次流式遍历并带哈希与正反控，收口前确认无孤儿取证进程。
