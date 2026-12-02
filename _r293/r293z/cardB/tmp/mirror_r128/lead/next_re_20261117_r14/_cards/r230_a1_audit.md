# R230 A1 跨家族只读审计卡（deepseek，只读，禁止执行类动作）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：不得修改仓库任何文件；只写 _r230/a1_audit.txt 一个输出文件。
允许：python3 + capstone + pefile + rg + objdump。禁止启动 gamemd.exe。

## 通用规则
- 一条 bash 命令完成全部核验并落 _r230/a1_audit.txt；全段扫描只用 md.disasm_lite()，严禁整段 .text 开 detail=True。
- 公共解析：sys.path.insert(0,'_r227'); from lib_pe import DATA,f2o,sec_of,SECS,TEXT_VA0,TEXT_VA1,IMAGEBASE。读字节用 DATA[f2o(va):f2o(va)+n]，读 dword 用 struct.unpack_from('<I',DATA,f2o(va))[0]。
- 对下列 12 条断言逐条输出 VERDICT <编号> TRUE/FALSE 与实测值。判定必须来自你自己解码的字节，不得引用任何注释或文档结论。

## 待审断言（主会话 R230 主张）
A1 0x407010 函数体恰 2 条指令：mov eax,dword ptr [0x87e728] 与 ret。
A2 0x407860 的 4 个到达点 0x5bc8cd/0x72072b/0x7522fb/0x752ae6，每处前 2 条指令均为 mov ecx,eax 与 call 0x407010，且不存在其他到达点（用 e8 字节暴力口径与线性解码口径双查并分别报数）。
A3 0x407860 首 8 字节为 51 53 55 33 ed 89 4c 24 08（即 push ecx / push ebx / push ebp / xor ebp,ebp / mov [esp+8],ecx 的编码）。
A4 0x407860 末尾 ret 的立即数为 8（两条出口 0x407872 与 0x40798e 与 0x4079b8 处的 ret 立即数分别为 8/8/8）。
A5 0x407860 体内 mov eax,0x1b58 位于 0x40787d，且其后不把 eax 用作分配尺寸；分配尺寸立即数为 0xf8（位于 0x40789c 的 push 0xf8）。
A6 0x407a30 与 0x407a60 两函数体长度均为 0x2e 字节，逐字节比较仅有 1 个字节不同，偏移为 +0xe，其余 0x2d 字节相同。
A7 0x407a30 与 0x407a60 体内各恰有 1 条 call，目标同为 0x4093b0（用 rel32 计算并报两处计算结果）。
A8 0x4079c0 / 0x407a30 / 0x407a60 三地址的 imm32 在 .text 中各出现恰 1 次，出现位置分别为 0x407958 / 0x407965 / 0x407972。
A9 0x4093b0 函数体首 7 条依次为 mov eax,[0x87e848] / test eax,eax / je（条件跳转）/ jmp eax / xor eax,eax / xor edx,edx / ret。
A10 0x4093c0 体内存在对 dword ptr [0x7e11d4] 的间接 call，且该 IAT 槽在导入表中对应 QueryPerformanceCounter。
A11 0x7c8e17 函数体恰 6 条指令，形态为 push 1 / push dword ptr [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret。
A12 0x4036c0 体内两条 call 的目标分别为 0x4035f0（位于 0x4036c9）与 0x402440（位于 0x4036d8），用 rel32 计算并报掩码后结果。

## 额外三问（各 3 行内作答，基于实测）
Q1 0x4072d0 函数体的指令条数与全部操作数原文是什么？它是否安装 vftable？
Q2 pefile 解析出的导入表条目总数是多少？0x87e848 是否在其中？
Q3 0x407860 体内 call 指令共几条，目标分别是哪些地址（按出现顺序）？

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r230/a1_audit.txt（含 12 条 VERDICT 与 3 个回答，末尾打印 AUDIT_DONE）。
回复里只报告：12 条 VERDICT 的 TRUE/FALSE 列表，以及与你主会话主张不一致的条目编号（若全一致则写 ALL_MATCH）。
