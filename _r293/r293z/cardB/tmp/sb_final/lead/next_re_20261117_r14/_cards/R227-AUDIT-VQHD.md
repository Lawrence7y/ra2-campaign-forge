# R227-AUDIT — 只读交叉复核：VQA VQHD 头字段 → 槽对选择键的语义闭合，以及 0x408095 真起点订正

## 边界
只读。不改任何既有文件，不派子代理。工作目录 /home/t628/projects/ra2-campaign-forge。
目标 ra2bench/gamemd.exe，先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，不等立刻停止并报告。
工具只允许 python3 + capstone + pefile。禁止 pip install / 联网 / ghidra / objdump。
段表（VA 形态）：.text VA 0x401000 off 0x1000 rawsize 0x3e0000 vsize 0x3df38d；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rdata VA 0x7e1000 off 0x3e1000。
.text 的 VA 到文件偏移：off = 0x1000 + (VA - 0x401000)。本卡所有地址都是 VA。

## 硬约束
1. 防 OOM：全 .text 扫描只能用 disasm_lite 或 64KB 分块流式；禁止整段 detail=True；禁止百万级 tuple 常驻。
2. capstone 的 op_str 不含助记符，做比较时要注意这一点（上一轮有断言因此写成 0/12 全 NG）。
3. 只允许在 _r227/ 下新建文件，文件名以 y_audit_r227_ 开头。
4. 回合上限 50，必须一次到位：写 1 个脚本，一条命令输出全部判定，脚本执行控制在 400 秒内。
5. 所有数字你自己实测，不要照抄下面的主张值。

## 待判定主张（逐条 PASS / PARTIAL / FAIL，给出你自己的数字）

### A VQHD 头读写路径
- A1：0x7c2803 的指令是 cmp edx, 0x2a，即 VQHD 块长度 42 字节。
- A2：0x7c280c 是 lea esi, [ebx + 0xe8]，即 42 字节头落在对象偏移 +0xe8。
- A3：读入调用是 0x7c2817 call dword ptr [ebp]，其中 ebp = ebx+0x40（描述符副本），selector 立即数 5。
- A4：分派器 0x7bf240 的表在 0x7bf374，共 9 项，第 5 项（idx 4）是 0x7bf289，其体内 call 0x7d07df 是 fread 形态（3 实参）。
- A5：0x7c2825..0x7c2850 共 12 条指令把头部字段搬到对象偏移 +0/+2/+4/+0x10/+0xc/+0xe。

### B f2/f3 的语义（核心）
- B1：对象 +0xf2 等价于 VQHD +0x0A，对象 +0xf3 等价于 VQHD +0x0B（0xe8+0x0a、0xe8+0x0b）。
- B2：0x7be677 读 word[esi+0xee]（VQHD+0x06）作被除数、0x7be67e 读 byte[esi+0xf2] 作除数，idiv 后商存 [esi+0x6c4]。
- B3：0x7be697 读 word[esi+0xf0]（VQHD+0x08）作被除数、0x7be68f 读 byte[esi+0xf3] 作除数，idiv 后商存 [esi+0x6c8]，两者乘积存 [esi+0x6cc]。
- B4：0x7be6b8 与 0x7be6c3 把 +0xf2 拼成 ch、+0xf3 拼成 cl，构成键 (f2<<8)|f3；0x7be713 用 sub ecx,0x402 后判 0x402 与 0x404 两条分支。
- B5：因此在 BlockW=4/BlockH=2 时键 = 0x402，BlockW=4/BlockH=4 时键 = 0x404，正好是上两个立即数。
- B6：工厂 0x7c2590 函数体内对对象 +0xee/+0xf0/+0xf2/+0xf3 的写入次数为 0（即这四个字节只来自文件头搬运，不由代码赋值）。

### C 0x408095 口径订正
- C1：0x408095 是真实指令起点（首字节 c6），字节序列 c6 86 f3 00 00 00 00，即 mov byte ptr [esi+0xf3], 0。
- C2：从 .text 基址 0x401000 顺序线性扫描（skipdata）时，指令流确实在 0x408095 处解出该指令。
- C3：0x408095 所在函数的入口是 0x408080，其前一条可执行指令是 0x408076 的 ret（c3），随后 9 个 0x90。

### D 反控（必须为真，否则说明脚本口径坏了）
- D1：从 .text 基址顺序扫描，0x6f07d9 处解出 88 9e f2 00 00 00 = mov byte ptr [esi+0xf2], bl。
- D2：全 .text 中小于 0x10 出现的 call/jmp 立即数到达 0x7c2590 的站点恰 1 个，地址 0x7597b4。
- D3：call 立即数到达 0x7be670 的站点恰 1 个，地址 0x7c2bff。

## 交付格式
一条命令输出：首行 sha256，A/B/C/D 各节标题，每条主张一行给 PASS/PARTIAL/FAIL 加你自己的实测数字与证据字节，最后一行 SUMMARY PASS=n PARTIAL=n FAIL=n。
禁止预估任何数字。发现与本卡不符，如实写 DISAGREE 并给出你的实测。
