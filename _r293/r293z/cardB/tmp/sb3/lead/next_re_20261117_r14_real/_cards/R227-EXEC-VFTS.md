# R227-EXEC-VFTS — 取证：0x7f6bf4 vftable 槽位语义 + 0x7ed9bc 第二接口表（obj+0x1f0）

## 边界
只读。不改任何既有文件，不派子代理。工作目录 /home/t628/projects/ra2-campaign-forge。
目标 ra2bench/gamemd.exe，先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，不等立刻停止并报错。
工具只允许 python3 + capstone + pefile。禁止 pip install / 联网 / ghidra。
段表（VA 形态）：.text VA 0x401000 off 0x1000 rawsize 0x3e0000 vsize 0x3df38d；.rdata VA 0x7e1000 off 0x3e1000 rawsize 0x31000；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rsrc VA 0xb7a000 off 0x47e000；.detour VA 0xb93000 off 0x497000。
.text 的 VA 到文件偏移：off = 0x1000 + (VA - 0x401000)。
重要口径：本轮所有地址都是 VA，不是 RVA。RVA 要加 0x400000 才是 VA。

## 硬约束
1. 防 OOM：全 .text 只能 disasm_lite 加 64KB 分块流式；禁止整段 detail=True；禁止把百万级 tuple 常驻内存。纯字节扫描用 struct 直读。
2. capstone 的 op_str 带空格，做子串匹配前先删空格。
3. 只允许在 _r227/ 下新建文件，文件名以 x_vfts_ 开头。
4. 回合上限 30，必须一次到位：写 1 个脚本，一条命令输出全部判定，脚本执行控制在 300 秒内。
5. 所有数字自己实测，禁止预估，禁止照抄下面的主张值。

## 待取证项（每项给出实测值与证据地址）

### A vftable 0x7f6bf4
- A1：0x7f6bf4 位于哪个段？它前面最邻近的「非 .text 指针」边界在哪（即向后和向前各连续多少个 dword 落在 .text 内）？给出该 .text 连续区间的起止地址与项数。
- A2：列出该表前 12 项的实际 VA 值，并判定每一项对应的目标是否处于指令边界（用 capstone 从 .text 起点顺序扫描建集合，或用 ret + 0x90/0xcc 填充法判定）。
- A3：全 .text 中以 imm32 形式写入 0x7f6bf4 的指令有几处？地址分别在？其中是否有 mov dword ptr [esi], 0x7f6bf4 形态（写 vftable 到对象首字段）？
- A4：0x7f6bf4 这张表里是否有任何项等于 0x7c2590（VQA 工厂）？是则给索引。

### B 第二接口表 0x7ed9bc
- B1：0x7ed9bc 位于哪个段？其连续 .text 指针区间起止地址与项数。
- B2：列出该表前 10 项 VA 值。
- B3：全 .text 中以 imm32 形式写入 0x7ed9bc 的指令地址列表（预期与 mov dword ptr [esi+0x1f0], 0x7ed9bc 同源）。
- B4：0x7ed9bc 表内是否有项等于 0x7be940、0x7bea40、0x7bf0b0、0x7bf140、0x7bf190 中任意一个？给索引。

### C 反控（必须给出，用来证明扫描口径没坏）
- C1：用同一套 imm32 扫描，统计写入 0x7be940 的指令数（应非 0，作为正控）。
- C2：用同一套 imm32 扫描，统计写入 0x401000 的指令数（0x401000 是 .text 首地址，作为对照）。

## 交付格式
一条命令输出：首行 sha256，然后 A/B/C 各节标题，每条一行给 实测值 + 证据地址列表（最多列 12 个），最后一行 SUMMARY items=n。
禁止预估任何数字。发现与本卡描述不符，如实写 DISAGREE 并给出你的实测。
