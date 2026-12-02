# R281-A-SEC2 — 二级表 0xb07e80 的索引链与元素字段消费面

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只输出实测字节与地址，禁止预估。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + capstone 5 + pefile；反汇编公共库已有：sys.path.insert(0,'_r279'); from n_util import rd, u32, u8, txt, MD（rd(va,n) 读 VA 起始 n 字节，txt(va,n) 返回 (addr, bytes.hex, mnemonic, op_str) 列表）。

二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)。

已有一条全 .text 指令转储可直接 grep，省时间：
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
格式每行 4 列制表符分隔：地址(hex 无 0x)  字节hex  助记符  操作数。共 1392706 行，capstone skipdata=True 全段线性扫描。用它 grep，不要自己重复全段扫描（内存红线）。

## 已知上游事实（不要重复验证，只作定位锚）

- 记录数组基址：对象 +0x1544 起，4 条记录，步长 0xf94。
- 记录 +0x38 是 dword，写者为 0x6a8224 的 mov dword ptr [ecx+0x38], eax。
- 二级表基址 0xb07e80，索引式实测两种：
  (1) 0x6a6519 lea edx, [ecx*8 + 0xb07e80]，其中 ecx 由 0x6a6510 lea ecx,[eax*8]; 0x6a6517 sub ecx,eax 得 7*eax，故元素步长 = 56 = 0x38；
  (2) 0x6a650b imul eax, eax, 0x3c 把记录 +0x38 乘 60，0x6a650e add eax, esi（内层计数器），0x6a652c cmp esi,0x3c; jl 循环 ⇒ 每行 60 个元素。

## 需要你实测并给出的四件事

T1. 二级表 0xb07e80 的元素步长 0x38 与每行 60 个元素，用至少两条互相独立的字节证据确认（例如另一处形如 [reg*8+0xb07e80] 的取址点，或另一处 imul ...,0x3c / cmp ...,0x3c 的循环），并给出每行字节数 60*0x38 与 4 行总量。同时报告 0xb07e80 与 0xb07dc8 两个全局之间的地址关系（是否紧邻、差多少字节）。

T2. 全 .text 中所有操作数里出现 0xb07e80 的站点逐条列出（用 insn.tsv grep），按所在函数分组，标出哪些是取址（lea/mov reg,imm），哪些是把该地址当基址做加法。若总数不超过 40 条请全列地址与助记符操作数。

T3. 元素 +0x24 写入常量 0xca 的站点：已见 0x6a82a0 mov dword ptr [eax+0x24], 0xca。请在该函数（起点 0x6a8220，往后再看至少 0x200 字节）内找出同一元素基址上其余被写字段的偏移与常量，给出它在循环内覆盖的字段集合。另外用 insn.tsv 查 0xca 作为立即数在 .text 出现的全部站点（形如 0xca 紧跟 mov/movzx/cmp/add 的），判断该常量是索引上限、id 还是状态值，给出你的依据。

T4. 记录 +0x38 的取值上界静态线索：找出所有读 mov reg, dword ptr [X+0x38] 后立刻参与 imul ...,0x3c 或 cmp ...,0x3c 的站点，判断 +0x38 是行数还是行内元素数，并给出至少一条反控（把 0x3c 换成 0x38 或把 0x38 换成 0x3c 后匹配数变化）。

## 纪律

- 每条结论必须给地址（0x 前缀）+ 字节序列。禁止只说函数名。
- 一次命令输出全部证据，禁止拆成多次单点命令试探。
- 禁止对整段 .text 开 detail=True 一次性 disasm；需要 detail 只对命中地址小窗口开。
- 不要触碰门禁脚本、不要读 harness / server.py / re_guardian.py / re-tool 源码。
- 卡面与报告中不要使用反引号字符。

## 交付

把脚本写 _r281_lead/cardA2.py，输出重定向 _r281_lead/cardA2.txt，脚本自带 PASS/FAIL 断言与正反控，末尾打印 PASS 数 / FAIL 数。最后用一句话汇总四问结论。
