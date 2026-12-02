# R209 第 17 段 跨家族审计卡（只读复核）

角色：audit / auditor（work/cn:deepseek-v4.1-flash）。只读，禁止修改任何文件。
预算：50 分钟。一次到位：一条命令出全部证据，禁止逐条命令磨预算。

## 环境
- 项目根 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 B，ImageBase 0x400000）
- PE 助手 _r185/pe185.py：RAW / r2o / dw / where / cstr / SECS / B[段名]
- 实测段表：.text 00401000..007e1000（vsize 0x3df38d）/.rdata 007e1000..00812000（vsize 0x30074）/.data 00812000..0087e000 / .rsrc 00b7a000..00b93000 / .detour 00b93000..00b96000
- capstone 5.0.7，注意 mnemonic 形状：F3 A7 解出的词是 'repe cmpsd' 整体（不是 'repe' 加 'cmpsd'），断言必须用子串判断
- 待审脚本：_r209/m180_iid.py、m181_cmpsd.py（若不存在看 stdout m181.out）、_r209/m183_cross.py 的同名 out、_r209/m184、m187、m190（产物：_r209/m181.out、m182.out、m183.out、m184.out、m186.out、m187.out、m188.out、m190.out 及同名 .json）
- 执行员独立产物：_r209/exec_s17/s17_iidfam.py、stdout.log、CONCLUSION.md
- 产物写 _r209/audit_s17.txt（不要覆盖 audit_s16.txt 等任何既有文件）

## 防 OOM 硬红线
严禁对整段 .text 开 capstone detail=True 一次性 md.disasm()；用 disasm_lite 或 <= 64 KB 分块；单地址小切片才开 detail。

## 待核验结论（逐条 TRUE / FALSE / PARTIAL + 你自己的复算数字）

A1 裸字节口径成立：全 .text 内 F3 A7（repe cmpsd）出现 **235** 次、F2 A7（repne cmpsd）**1** 次、
   F3 A6（repe cmpsb）**15** 次、F3 A5（rep movsd）**1483** 次。而 capstone 线性扫描（disasm_lite，
   64 KB 分块）只报 cmpsd 总数 **112**（另一执行员报 233）。请判定：235 - 112 = 123 的差额从何而来，
   是扫描漏解、还是 112 里已排除某些地址。给出你自己的两个数。

A2 配对判据：全 .text 扫描中，若「最近一次 mov edi, imm32」的 imm 落在 [0x7e1000, 0x812000) 且与
   cmpsd 指令地址差 < 24 B，记为合格配对。主会话实测 **112** 个配对、**28** 个不同 edi 常量；
   执行员实测 **225** 个配对、**29** 个不同常量。请独立复算，并判定谁的口径有系统性偏差
   （提示：注意执行员报的 cmpsd 总数 233 与裸字节 235 接近；主会话报 112）。

A3 「一个 mov edi,imm 是 QI 分发器成员」必须按函数归属，不能按填充串启发式分组。
   主会话给出反例：0x6bee40 是 16 B 构造桩（mov eax,ecx / mov [eax+4],0 / mov [eax],0x7f3768 / ret），
   其字节 0x6bee4f 为 C3，紧随其后的 0x6bee50 才是 QI 分发器起点；任何把 0x6bee80 的 cmpsd 归到
   0x6bee40 的分组都是错的。请核：全 .text 里形如 8B C1 C7 40 04 00 00 00 00 C7 00 <imm32> C3 的
   16 B 构造桩共有多少个？主会话报 **78** 个（其中 77 个虚表地址以 0x18=24 B 等距连成 0x7f3768..0x7f3e88）。
   请独立复算桩数与间距。

A4 主会话用「对每个 cmpsd 站点在 [t-1024, t) 内回溯，取能线性解码精确落在 t 且中途不遇 ret/int3 的最小起点」
   的解析器，实测对 6 个已知真值有 4 个 FAIL（0x5125d0 解到 0x5125a6 而非 0x5125a0；0x55a9df 解到 0x55a9b3 而非 0x55a9b0）。
   请解释这个解析器为何会提前 6/3 字节，并给出一行修正（不回写代码，只描述判据）。

A5 0x410260 是 IID 分发器：体 0x410260..0x4102fa、3 条 ret（0x41026f / 0x4102ec / 0x4102f8）、
   之后 0x4102fb..0x4102ff 共 5 个 0x90、0x410300 起是 mov eax,1 / ret 4 的另一个函数。
   体内比较 4 个 IID 常量：0x7f7c90 / 0x7f7c80（{00000109-0000-0000-C000-000000000046}）/
   0x7f7c70（{0000010C-0000-0000-C000-000000000046}）/ 0x7e9ae0。HRESULT 为 0x80004003 与 0x80004002。
   请判定这两个 IID 号对应的 Win32 接口名（00000109 与 0000010C 是 ole32/IPersist 号段），
   并判断主会话「它们是 IPersistStream 与 IPersist」的归属是否成立。若无法从本机资料确证，写 not_determined。

A6 地址对齐陷阱：0x4142b1 起读 dword = 0x7e9b40bf，0x4142b2 起读 dword = 0x7e9b40。
   主会话据此断言「按裸字节 bf+imm32 找 IID 站点会错位 1 字节」。请核这两个 dword，并说明
   capstone 报的 mov edi 站点 0x4142b1 与 imm32 裸字节地址 0x4142b2 之间的关系。

A7 主会话的 push imm32 口径复现：全镜像裸字节 68+imm32 计数，0x7f7c90 = **56**、0x7f7c80 = **60**、
   0x7f7c70 = **0**、0x7e9ae0 = **0**、0x7e9b40 = **0**、0x7f7ca0 = **0**。
   请独立复算这 6 个数，并判断「0x7f7c70 的 push 站点为 0」是否真的成立（历史上 R116 曾以此立论）。

A8 主会话的 addref 转发判据：57 组里有 19 组体内含 call dword ptr [reg+4]。请核该数，
   并指出该判据把「vtbl 槽 1」误判成 AddRef 的风险点（0x414290 的 call [ecx+4] 即为此例）。

## 输出格式
对 A1..A8 每条给：结论（TRUE / FALSE / PARTIAL / not_determined）+ 你的复算数字 + 差异解释。
最后给「方法学风险」一段：本次普查里最容易被高估的指标是哪一个，给一个能证伪它的具体地址。

诚实要求：做不到写 not_determined，禁止用主会话的数字直接回填。
EOF
