# R289-B-ROWCOUNT — 0x6a8220 行数界的入参来源与分支 B 下界 0xf2 的独立复算

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone。二进制：ra2bench/gamemd.exe，ImageBase 0x400000。

指令转储：_r281_lead/insn.tsv，4 列制表符分隔 p[0]=地址 p[1]=字节 p[2]=助记符 p[3]=操作数，共 1392706 行。严禁自己重扫全段（防 OOM 硬红线：不得对整段 .text 开 detail=True）。

## 需要你回答的问题

R288 给出的可见行数闭式是 N = (界 − 0x4c − e)/50，并在分支 A 取界 0x112 得 N=3、分支 B 取界 0xf2 得 N=2。主会话按 0x6a51ae..0x6a51d7 的字节重算分支 B 得到 0x142（不是 0xf2），差值 0x50。请你独立判断：**是 R288 的 0xf2 错，还是主会话的重算错**，并给出 N 的界到底是哪一个量。

## 上游锚点（作为定位，不要重复验证）

- 分支 B 的字节：0x6a5195 lea ecx,[esp+8]；0x6a5199 call 0x72ad90；0x6a519e mov esi,eax；0x6a51a0 mov eax,[esi]；0x6a51a2 mov ecx,[esi+4]；0x6a51a5 mov edx,[esi+8]；0x6a51a8 mov esi,[esi+0xc]；0x6a51ab lea ebx,[edx+eax]；0x6a51ae mov edx,[0x7f5bfc]；0x6a51b4 mov eax,[0x7f5bf8]；0x6a51b9 add edx,esi；0x6a51bb mov [0x886f98],eax；0x6a51c0 mov [0x886f90],ebx；0x6a51c6 mov [0x886f94],0x9e；0x6a51d0 lea eax,[edx+ecx-0x9e]；0x6a51d7 mov [0x886f9c],eax。
- 0x72ad90 返回：ret[0] = 0xa8 当且仅当 [0xa8eb7c]==0 且 [0xa8ed6b]==0，否则 0；ret[4]=0；ret[8]=[0xa8eb84]-0xa8；ret[0xc]=[0xa8eb88]-0x20。
- .rdata 常量实测：dword[0x7f5bf8]=0xa8、dword[0x7f5bfc]=0x20、dword[0x7f5c00]=0xf。
- 记录循环 0x6a54f1..0x6a553b，其中 0x6a552c call 0x6a8220，调用前 0x6a5526 lea ecx,[esi-0x24]、0x6a5529 mov [edx+0xc],eax。
- 0x6a8220 内部指令在 0x6a8249..0x6a8258 与 0x6a8314..0x6a8330 两处消费行数（R288 记载为 sub 消费 0xb0b4f8、div 50、N=(界−0x4c−e)/50）。

## 需要你实测并给出的四件事

T1. 调用点实参：把 0x6a54f1..0x6a554e 逐条转储（地址+字节+助记符+操作数）。给出 0x6a552c 调用瞬间 ecx / edx / 栈上参数的表达式（用 esi、ebp、edi 的当前值表达），并给出 ebp=0 第一轮时的具体值（esi 初值由 0x6a54f5 给出，请以字节为据）。明确指出 0x6a8220 的哪一个参数承载「界」。

T2. 0x6a8220 行数闭式独立推导：逐条转储 0x6a8220..0x6a8340。给出（a）它读取的每个全局或参数地址，（b）每条算术指令的作用，（c）闭式的精确形式（含所有常数与取整方向，给出确定取整方向的字节依据），（d）该闭式的自变量用的是 界 还是 [0xb0b4f8]+常数。必须说明 界 是从哪个参数读入的（给出读入指令地址与字节）。

T3. 分支 B 的界独立复算：按 T1/T2 的结论与分支 B 的字节，给出 [0x886f9c] 在 W=0x280 / H=0x1e0 下的数值，并给出它在 W/H 为任意值时的表达式。然后判断 0xf2 能否由该表达式在 [0x7f5bfc]=0x20、H∈{0x1e0,0x258,0x190}、ret[4]=0 这些取值下复现；若不能，给出与 0x142 的差值并说明 R288 可能的算式错误位置（只给可机械验证的候选算式，不要猜动机）。

T4. N 的两支：分别用界 0x112 与 T3 得到的界代入 T2 的闭式，给出 N 的整数值；再用几何上限判据（记录起点 y=0xe3、行步长 0x32、面板下界 0x190 或 [0x886f9c]）判断哪个 N 与几何一致。正控：把闭式里的常数 0x45 改成 0x44 与 0x46，给出 N 是否变化（应变化，否则闭式本身可疑）；反控：把 [0x886f94]=0x9e 改成 0xa0，验证 N 是否不变（若不变，说明 0x9e 与 0x45 相消，R288 的「相消」说法成立）。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列，禁止只给函数名。
- 一次命令输出全部证据：脚本写 _r289/cardB.py，运行结果写 _r289/cardB.txt，报告末尾给 TOTAL/PASS/FAIL 三个计数。
- 禁止对整段 .text 开 detail=True；命中地址单独小窗口才可开 detail。
- 不碰门禁脚本；不读 harness / server.py / re_guardian.py / re-tool 源码；不追查历史轮次取消原因。
- 卡面与报告中不要出现反引号字符。
