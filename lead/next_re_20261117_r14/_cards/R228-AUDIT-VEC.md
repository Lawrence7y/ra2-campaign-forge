# R228-AUDIT — 只读交叉复核：VectorClass / DynamicVectorClass 两张 vftable 的槽语义、对象布局与 0x6f06e0 到达面

## 边界
只读。不改任何既有文件，不派子代理。工作目录 /home/t628/projects/ra2-campaign-forge。
目标 ra2bench/gamemd.exe，先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，不等立刻停止并报告。
工具只允许 python3 + capstone + pefile。禁止 pip install / 联网 / ghidra / objdump。
段表（VA 形态）：.text VA 0x401000 off 0x1000 rawsize 0x3e0000 vsize 0x3df38d；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rdata VA 0x7e1000 off 0x3e1000 rawsize 0xc2000。
.text 的 VA 到文件偏移：off = 0x1000 + (VA - 0x401000)。本卡所有地址都是 VA。
可复用 _r227/lib_pe.py（DATA / f2o / sec_of / SECS / TEXT_VA0 / TEXT_VA1 / IMAGEBASE），sys.path.insert 后 import lib_pe。

## 硬约束
1. 防 OOM：全 .text 扫描只能用 disasm_lite 或 64KB 分块流式；禁止对整段 .text 开 detail=True；禁止百万级 tuple 常驻。
2. capstone disasm_lite 元组是 (address, size, mnemonic, op_str)；mnemonic 在索引 2、op_str 在索引 3。
3. 只允许在 _r228/ 下新建文件，文件名以 y_audit_r228_ 开头。
4. 回合上限 50，必须一次到位：写 1 个脚本，一条命令输出全部判定，脚本执行控制在 450 秒内。
5. 所有数字你自己实测，不要照抄下面的主张值。发现与本卡不符，如实写 DISAGREE 并给出你的实测。

## 待判定主张（逐条 PASS / PARTIAL / FAIL，给出你自己的数字）

### A 两张表的结构与 RTTI 归属
- A1：0x7ed480 起连续 7 个 dword 全在 .text，第 8 个 dword（0x7ed49c）不在 .text。
- A2：0x7ed9bc 起连续 7 个 dword 全在 .text，第 8 个 dword（0x7ed9d8）不在 .text。
- A3：0x7ed480 前一个 dword 是 0x8055e0，0x7ed9bc 前一个 dword 是 0x805b10，两者都指向 .rdata。
- A4：0x8055e0 是 MSVC COL 记录（+0 sig ∈ {0,1,2}，+8 == 0，+12 指 .data 里 pTD，+16 指 .rdata 里 pCHD），且 +12 指向的 TD 内联名 == .?AV?$VectorClass@PAVCellClass@@@@。
- A5：0x805b10 同理，其 TD 内联名 == .?AV?$DynamicVectorClass@PAVCellClass@@@@。
- A6：两条 COL 的 mdisp 字段（+4）都为 0。
- A7：反控 —— 0x7ed478 与 0x7ed9b4 都不在 COL 池里。

### B 槽表
- B1：两表逐槽比对，同址槽号恰为 [1, 6]（0x589ca0 与 0x588ef0），异址槽号恰为 [0,2,3,4,5]。
- B2：14 个槽地址去重后是 12 个不同函数入口。
- B3：全部 12 个入口都是对齐指令边界（能直接从该地址反汇编出合法指令流）。

### C 槽语义
- C1：0x589060 与 0x5ad570 都是 scalar deleting destructor 形态（体内有 test 立即数 1 的分支 + 两次 call 0x7c8b3d + 两条出口 ret 4）。
- C2：0x589d90 与 0x5ac5a0 都是清理形态（体内有 call 0x7c8b3d，并把数组指针字段清零）。
- C3：0x5ac5a0 比 0x589d90 多写一个字段 [esi+0x10]=0，0x589d90 体内完全不访问 +0x10。
- C4：0x589ce0 与 0x5ad010 都含 lea eax,[ebp*4] 与 call 0x7c8e17（分配器）。
- C5：0x589e00 与 0x5ac5d0 逐指令同构（同长度，除 jcc 相对目标地址外 mnemonic 与 op_str 完全一致），形态是 (栈参数 - [ecx+4]) >> 2。
- C6：0x589dc0 与 0x5ad0c0 都是线性查找求下标形态，但循环上界字段不同：前者读 [ecx+8]，后者读 [ecx+0x10]。
- C7：0x588ef0 是下标取元素形态：mov eax,[ecx+4] ; mov ecx,[esp+4] ; mov eax,[eax+ecx*4] ; ret 4。
- C8：12 个入口作为 call/jmp 直接目标被 .text 命中的次数都是 0。

### D 构造与引用面
- D1：dword 0x7ed480 在全文件出现 14 次，全部在 .text。
- D2：dword 0x7ed9bc 在全文件出现 5 次，全部在 .text。
- D3：这 19 个字节命中点全部落在某条 mov 指令的 imm32 位置上（不是数据表也不是别的指令）。
- D4：0x763313 处的指令字节是 c7 06 bc d9 7e 00，即 mov dword ptr [esi], 0x7ed9bc；同函数稍前 0x7632eb 字节是 c7 06 80 d4 7e 00，即 mov dword ptr [esi], 0x7ed480。
- D5：同一构造器在 0x763319 写 [esi+0x14]=0xa、0x763320 写 [esi+0x10]=0。
- D6：0x75e9fe 与 0x75ea25 是 mov dword ptr [esi+0x1f0], imm 形态，前者 imm=0x7ed480、后者 imm=0x7ed9bc，两者相隔 0x27 字节。
- D7：0x75e9e7 写 [esi+0x1f8]=5，0x75e9f1 写 byte [esi+0x1fc]=1，0x75e9f8 写 byte [esi+0x1fd]=bl。
- D8：0x7c8b3d 函数体是 ff 74 24 04 e8 a2 08 00 00 59 c3（push [esp+4] ; call 0x7c93e8 ; pop ecx ; ret）。
- D9：0x7c8e17 函数体是 6a 01 ff 74 24 08 e8 20 06 00 00 59 59 c3。

### E 0x6f06e0 到达面（本卡最重要的一条订正）
- E1：0x6f06e0 是函数入口（前一条可执行指令是 0x6f06df 的 nop 填充，不是函数体中段）。
- E2：全 .text 中对齐的 call 立即数等于 0x6f06e0 的站点恰 3 个，地址分别是 0x6c2551、0x6f198a、0x6f1a70。
- E3：全 .text 中对齐的 jmp 立即数等于 0x6f06e0 的站点为 0 个。
- E4：dword 0x6f06e0 在全文件逐段原始字节中出现 0 次。
- E5：用原始字节暴力扫 e8/e9 后跟 rel32 的方式（不经 capstone）复算 0x6f06e0 的到达站点，结果同样是 3 个，且地址与 E2 一致。
- E6：0x6f06e0 体内按顺序写 [esi+0xf0..+0xf7] 八字节，源寄存器序列是 al, bl, bl, bl, bl, al, bl, bl。
- E7：0x6f06e0 体内在 0x6f07fd..0x6f0817 依次写 [esi]=0x7f47d0、[esi+4]=0x7f47b4、[esi+8]=0x7f47ac、[esi+0xc]=0x7f47a4。
- E8：0x6f06e0 体内写 [esi+0xec]=9（立即数 9），写 [esi+0xb4]=7（立即数 7）。

## 交付格式
一条命令输出：首行 sha256，A/B/C/D/E 各节标题，每条主张一行给 PASS/PARTIAL/FAIL 加你自己的实测数字与证据字节，最后一行 SUMMARY PASS=n PARTIAL=n FAIL=n。
禁止预估任何数字。
