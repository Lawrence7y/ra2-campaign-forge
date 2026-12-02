# R291E-A — 0x5d79d0 call [edx+4] 间接调用目标的静态收敛性检验

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000 原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 16 字节窗口开启；禁止整段 .text 一次性 disasm；后台命令带 timeout。

## 开局问题与判据

R291 待办①问：0x5d79d0 的 call [edx+4] 目标能否从 RTTI/虚表静态收敛到具体函数集？
候选 H1：edx 在同一函数体内由 mov edx,偏移形式从已知虚表地址装入或经 [reg] 装入已知虚表指针，slot+4 的值可由静态字节确定，目标可收敛。
候选 H2：edx 来自参数、堆对象或多个虚表汇合，slot+4 静态不唯一，无法收敛，须转 win-main 动态。
区分观察：给出 edx 在 call 前的全部静态定义路径与每条路径的 slot+4 取值；若存在两条以上不同取值且都由可达路径供给，判 H2。

## 上游锚点（仅定位，不重复验证）

- 0x5d79d0 附近存在 call [edx+4] 形态的间接调用，edx 是寄存器间接目标。
- 已闭合证据：vt==[esi] 对象模型；0x7eed20 是 0xabfda0 对象的虚表，0x5d8713 mov [esi],0x7eed20。
- 虚表 0x7eed20 的 slot3/5/6/4 已定名（0x5d8110 reset、0x5d8140 ItemToIndexLike、0x5d8160 operator[]、0x5d87e0 find/index-of），slot1/slot0/slot2 也有前轮结论。

## 需要一次脚本算完并输出的事项

T1. 在 insn.tsv 中精确定位 0x5d79d0 及其前后至少 40 条指令，逐条打印地址、字节、助记符、操作数。确认 call [edx+4] 的字节与助记符，并报告该调用点是否是 call dword ptr [edx+4]。正控：必须命中 0x5d79d0 且出现 [edx+4] 形态。反控：0x5d8713 mov [esi],0x7eed20 必须不在此窗口内被误认为调用点。

T2. 在 insn.tsv 文本中搜索所有把 0x7eed20 作为立即数写入寄存器的指令，以及所有 mov edx,[reg] 类装入（重点在函数 0x5d79d0 所在函数体内）。从函数起点到调用点回溯 edx 的全部定义点，列出每条定义路径的地址、指令、来源（常量虚表/栈参数/堆对象/未知）。若定义点跨函数边界（来自参数），明确记为外部输入。正控：0x5d8713 若被列为基址写入必须给出正确地址；反控：仅在同一函数体内的定义算内部路径，外部参数单独标注。

T3. 对 T2 中每条可静态解析的虚表基址，从 PE 原始字节按 ImageBase 映射读取对应虚表 slot+4（即虚表基址+4 的 4 字节小端），再在 insn.tsv 查该地址是否有函数入口或代码引用。若 slot+4 是一个具体函数地址，给出地址与间接目标名（若可从已有结论查到）。正控：0x7eed20 的 slot 值序列必须与历史虚表字节一致；反控：若 slot+4 读出的数据落在非代码段，必须报告为不可解析。

T4. 统计 call [edx+4] 在整个语料中的出现次数与地址列表，报告其中有多少处能像 T3 一样静态解析到唯一目标。正控：0x5d79d0 必须在列表中。反控：不得把 call [eax+4] 等其他寄存器形态混入本统计。

T5. 给 H1 或 H2 裁决，并明确哪些后续取证可使结论升级（例如 win-main 动态采样 edx 运行值）。禁止把静态不可收敛表述为运行时不存在。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291e/cardA.py，输出写 _r291/r291e/cardA.txt；报告必须含正反控、脚本自测；每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
