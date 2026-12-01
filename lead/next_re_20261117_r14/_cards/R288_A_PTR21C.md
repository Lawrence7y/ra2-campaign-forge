# R288-A-PTR21C — 0x731060 的 [esi+0x21c] 指针字段类型归属与写站点全普查

## 身份与任务

你是 gamemd.exe 静态逆向执行员（只读静态，禁止启动 exe）。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone + i686-w64-mingw32-objdump。二进制 ra2bench/gamemd.exe，ImageBase 0x400000。

指令转储：_r281_lead/insn.tsv，4 列制表符分隔：p[0]=地址(十六进制无 0x) p[1]=字节 p[2]=助记符 p[3]=操作数，共 1392706 行，覆盖 .text 全段。禁止自己重扫全段（防 OOM 红线：不得对整段 .text 开 detail=True 一次性 disasm；需要看函数体时只对已知地址开 <=0x400 字节小窗口）。

段布局（已实测）：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000 rawsize 0x6c000（即 .data 原始数据只到 VA 0x87e000，其后为运行期零填充 BSS）。

## 已知上游锚点（不要重复验证，直接用）

- 0x731060 CreateTeam 体 39 条，唯一 ret@0x7310ce。关键序列：0x731072 mov eax,[0xa8ec7c]；0x731077 mov esi,[eax+edi*4]；0x731083 mov ecx,[esi+0x21c]；0x731089 test eax,eax（eax=[0xa8b238]）；0x73108b jne 0x731095；0x73108d mov al,[ecx+0x1ed]；0x731095 call 0x50b6f0；0x73109e mov ecx,[esi+0x214]；0x7310a4 lea eax,[ebp-1]；0x7310a7 cmp ecx,eax；0x7310ab mov [esi+0x214],0xffffffff；0x7310b5 mov cl,[esi+0x83]；0x7310bf mov [esi+0x214],eax。
- 0xa8ec7c 是 DynamicVectorClass<PAVTechnoClass> 实例的数组指针槽（vtable 0x7e17ac，RTTI 直证），同块 0xa8ec78 vptr / 0xa8ec88 count / 0xa8ec8c capacity=0xa，静态构造 0x4e79e0、静态析构 0x4e7a20。
- 0x50b6f0 体：0x50b6f0 mov eax,[0xa8b238]；test；jne 0x50b716；0x50b6f9 mov al,[ecx+0x1ec]；test；jne 0x50b710；0x50b703 mov al,[ecx+0x1ed]；test；jne；xor eax,eax；ret。即返回 ([ecx+0x1ec] != 0) || ([ecx+0x1ed] != 0)（当 0xa8b238==0 时）。
- 0x50b6f0 静态调用点 217 处。

## 你要实测并给出的四件事

T1. 0x21c 偏移的写站点全表。用 insn.tsv 一次扫描，正则匹配操作数里所有形如 [reg + 0x21c] 的引用（reg 限于 eax/ebx/ecx/edx/esi/edi/ebp，不含 esp/ebp-栈槽），按「目的操作数在左」筛出写站点，给出：站点地址 + 字节 + 助记符 + 操作数 + 所在函数起始地址。函数起址判据必须写清（向前找最近的 push ebp/mov ebp,esp 序对，或最近的前一条 ret 之后第一条指令，给出该判据指令的地址与字节）。同时给出总引用数与写/读两个分类计数。上游已测得的写站点基准是 9 个 dword 写 + 1 个 byte 写（0x69712e mov byte ptr [ebp+0x21c],1），若你的正则口径与之不一致，必须给出差异原因。

T2. 每个写站点的右值来源分类（本卡核心）。对 T1 的每个写站点，给出写入寄存器/立即数是什么，并往前 12 条指令内找该寄存器的定义（地址+字节+助记符）；据此把写站点分成三类：(a) 初始化写（写入 0 或常量，位于构造/复位路径）；(b) 转移写（写入另一寄存器值，形如 A->B 转移/交换）；(c) 其它。给出三类各多少个，并明确：是否存在「写入的是某个全局容器元素地址」的站点（即 [esi+0x21c] 被写成列表元素），若有逐条列出。

T3. [esi+0x21c] 的读者类型判定。取 0x50b6f0 的 217 个调用点，逐个判定调用前 ecx 的来源（一条赋值链回推，最多 4 跳），给出分类计数表：来自 [x+0x21c] 的多少处、来自 [x+0x214] 的多少处、其它各多少处。再对「来自 [x+0x21c]」的调用点，给出其所在函数的函数起址与所在函数是否属于 TechnoClass 家族（用 RTTI：找该类 vtable 的 COL→TypeDescriptor 名，判据方法与已知一致：vtable-4 处的 dword 是 COL 指针，COL+0xc 是 TypeDescriptor 指针，TypeDescriptor+8 是名字串）。结论必须写明：[esi+0x21c] 在全镜像内是否恒指向同一类型的对象；若不是，给出反例地址。

T4. 正反控。
正控1：0x731083 的字节应为 8b 8e 1c 02 00 00（mov ecx,[esi+0x21c]），实测并给字节。
正控2：0x50b6f0 的首字节应为 a1 38 b2 a8 00（mov eax,[0xa8b238]），实测并给字节。
反控1：偏移 0x218 与 0x220 的写站点数（用于证明 0x21c 不是被正则邻接误命中），给两个数字与各自前 5 个站点。
反控2：把同一个正则套在 0x21d 与 0x21b 上（非 dword 对齐偏移），给两个数字；若均明显小于 0x21c，则说明 0x21c 是真实 dword 字段而非统计噪声。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列，禁止只给函数名或只给助记符。
- 一条命令输出全部证据：脚本写 _r288b/cardA.py，运行输出写 _r288b/cardA.txt，报告末尾给 TOTAL/PASS/FAIL 三个计数。
- 只读：不得修改 STATUS_BOARD.md / R14_COMMON.md / LEAD_LOCK / GOAL_THREE_TARGETS_20261018.md / check_disc.py / FACT_INDEX* / 任何 _cards 以外的库文件。
- 不读 harness / server.py / re_guardian.py / re-tool 源码，不追查历史轮次取消原因。
- 卡面与报告中不要出现反引号字符。
