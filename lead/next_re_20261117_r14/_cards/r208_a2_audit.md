# R208 A2 跨家族只读审计卡（deepseek，只读，禁止执行类动作）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：不得修改仓库任何文件；只写 _r208/a2_audit.txt 一个输出文件。
允许：python3 + capstone；禁止启动 gamemd.exe。

## 通用规则
- 一条 bash 命令完成全部核验并落 _r208/a2_audit.txt，末尾打印 AUDIT_DONE。
- 公共解析：sys.path.insert(0,'_r185'); import pe185 as P。DATA=P.RAW；P.r2o(va) 取文件偏移；P.B['.text']['lo'] 与 ['hi_file'] 为段界；P.where(va)；P.dw(va)；P.cstr(va,n)。
- 反汇编：from capstone import Cs,CS_ARCH_X86,CS_MODE_32。
- 防 OOM：全段 .text 约 4 MB，只准用 md.disasm_lite() 并且按 64 KB 分块流式迭代；严禁整段 md.disasm() 或 detail=True。
- 函数体尾部判据（统一口径）：从起点顺序解码，遇 ret/ret imm 后，若下一条是 nop 或 0xCC 或该地址是某个直接 call/jmp 的目标，即判函数体结束。
- 逐条输出 VERDICT <编号> TRUE/FALSE 与实测值。判定必须来自你自己解码的字节，不得引用任何注释、文档或历史结论。

## 待审断言（主会话 R208 主张）

A1 0x7be670 体内恰有 2 条 idiv（地址 0x7be685 与 0x7be69f），且除数分别由 0x7be67e 的 mov cl,byte [esi+0xf2] 与 0x7be68f 的 mov cl,byte [esi+0xf3] 装载。

A2 0x7be670 体内被除数的被赋值寄存器来自 word 读：0x7be677 为 mov ax,word [esi+0xee]（配 0x7be673 xor eax,eax 清高位），0x7be697 为 mov ax,word [esi+0xf0]（配 0x7be695 xor eax,eax）。

A3 0x7be670 体内写 [esi+0x6c4] 只有 1 处（0x7be689）、写 [esi+0x6c8] 只有 1 处（0x7be6ac）、写 [esi+0x6cc] 只有 1 处（0x7be6b2），且 0x7be6a9 的 imul edx,eax 位于 0x7be6ac 之前、0x7be6b2 之后被写出的 edx 就是这个乘积。

A4 在地址区间 [0x7be400,0x7c4000) 内，操作数含 + 0x6c4] 的指令恰 3 条（0x7be689 写、0x7be6a1 读、0x7be988 读）；含 + 0x6c8] 的恰 2 条（0x7be6ac 写、0x7be98e 读）；含 + 0x6cc] 的恰 1 条（0x7be6b2 写，无读者）。

A5 全 .text 内操作数含 + 0x6cc] 的指令数为 62，其中解码器簇 [0x7be400,0x7c4000) 内只有 1 条（即 A4 的写站）。

A6 函数 0x7be940 的体为 90 条指令、区间 [0x7be940,0x7bea33)、末尾单条 ret。

A7 0x7be940 体内在 0x7bea00 到 0x7bea05 之间按顺序压 6 个实参：push edx、push ecx、push edi、push ebp、push ebx 与 push dword [esi+0x1ac]，随后 0x7bea05 jne 0x7bea0f 选择 0x7bea07 call dword ptr [esi+0x784] 或 0x7bea0f call dword ptr [esi+0x788]。

A8 0x7be940 体内 0x7be988 与 0x7be98e 两条读出的 +0x6c4 与 +0x6c8 值即 A7 中压栈的 ecx 与 edx 两个实参（中间无对 ecx/edx 的改写，除 0x7be9d2 与 0x7be9e6 从栈回填 edx/ecx 的两次 mov）。

A9 分支体 [0x7be7d0,0x7be82a) 共 21 条指令，其中对 [esi+0x784] 的立即数写 2 处（0x7be7df=0x7c4260、0x7be7f8=0x7c6d40），对 [esi+0x788] 的立即数写 3 处（0x7be7e9=0x7c43a0、0x7be811=0x7c57d0、0x7be820=0x7c53a0）。

A10 分支体 [0x7be728,0x7be7d0) 共 44 条指令，其中对 [esi+0x784] 的立即数写 5 处（0x7be741=0x7c3d60、0x7be75a=0x7c6fc8、0x7be773=0x7c6dd6、0x7be7c1=0x7c6e94 及 1 处非立即数来源不计），对 [esi+0x788] 的立即数写 5 处（0x7be74b=0x7c3eb0、0x7be764=0x7c39c0、0x7be78c=0x7c4b80、0x7be79f=0x7c4f90、0x7be7ae=0x7c4730）。

A11 两条分支读同一个选择子字节 byte [esi+0x108]：0x402 支在 0x7be7d0 读、0x404 支在 0x7be72a 读；两支另都读 byte [esi+0xea] 并用 test cl,4 判定（0x7be783 与 0x7be808）。

A12 函数 0x408080 的三处直接 call（0x72073e、0x752311、0x752afc）所在宿主分别为 0x720590、0x752290、0x752ad0，三宿主函数体内均不存在「mov dword ptr [reg(+off)], imm32 且该 imm32 指向一张首槽为 .text 地址的表」形式的 vftable 安装（即安装数 0）。

A13 三个宿主里只有 0x720590 体较长（156 条，区间 [0x720590,0x720769)），另两个分别 39 条 [0x752290,0x75233e) 与 24 条 [0x752ad0,0x752b33)；三个函数体末尾都以 ret/ret imm 结束，且 0x752290 与 0x752ad0 的调用者都是 0x406d14 / 0x406d19（同一宿主 0x406ce1）。

A14 三处 call 前都紧跟 call 0x407860（0x72072b、0x7522fb、0x752ae6），且 0x407860 的返回值落点分别为 [ebx+0x2c]、[0xb1d4cc]、[0xb1d4d8]。

A15 全 .text 内形如 mov dword ptr [reg + 0xd4], imm32 且 imm32 能解析出 .?A 类名的站点数为 0（即 obj+0xd4 不是用立即数虚表安装的）；同口径下 0x402440 体内对 +0xd4 只有 3 处读（0x402443、0x402458、0x402463），无写。

## 反控（必须做并报结果）
N1 用 A4 的同一口径把偏移改成 +0x6d4，在 [0x7be400,0x7c4000) 内命中数必须不等于 A4 的 3/2/1 三值之和。
N2 用 A10 的同一 body() 口径对 0x7be728 与 0x7be7d0 各取一次体，两者指令数必须不同（不得相等）。
N3 在 [0x500000,0x501000) 内做 A5 口径扫描，+0x6cc] 命中数必须为 0。

## 三问（各 3 行内作答，基于实测）
Q1 0x7be670 的两条 idiv 的商在语义上是否分别等于「word[+0xee] 除以 byte[+0xf2]」与「word[+0xf0] 除以 byte[+0xf3]」？给出你实测的被除数寄存器装载指令地址。
Q2 0x7be940 压栈的 6 个实参中，第 4 与第 5 个是否就是 +0x6c4 与 +0x6c8（按 push 逆序还原）？
Q3 0x408080 与 0x407860 是否出现在任何 vftable 槽（即是否可作虚函数）？给出你实测的引用计数。

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r208/a2_audit.txt（15 条 VERDICT + 3 反控 + 3 问，末尾 AUDIT_DONE）。
回复里只报告：15 条 VERDICT 的 TRUE/FALSE 列表 + 与主张不一致的条目编号（全一致写 ALL_MATCH）。
