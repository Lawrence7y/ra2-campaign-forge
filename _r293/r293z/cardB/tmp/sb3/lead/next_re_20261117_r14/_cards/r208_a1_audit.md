# R208 A1 跨家族只读审计卡（deepseek，只读，禁止执行类动作）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：不得修改仓库任何文件；只写 _r208/a1_audit.txt 一个输出文件。
允许：python3 + capstone + pefile、rg。禁止启动 gamemd.exe。

## 通用规则
- 一条 bash 命令完成全部核验并落 _r208/a1_audit.txt；全段扫描只用 md.disasm_lite()，严禁整段 .text 开 detail=True；不得把 140 万条指令存成 list 保留（会 OOM），第一遍只存 array('I') 起点 + 命中项。
- 公共解析：sys.path.insert(0,'_r227'); from lib_pe import DATA,f2o,sec_of,SECS,TEXT_VA0,TEXT_VA1,IMAGEBASE。读字节 DATA[f2o(va):f2o(va)+n]；读 dword struct.unpack_from('<I',DATA,f2o(va))[0]。
- 函数体尾部判定：从起点顺序解码，遇 ret/ret imm 后若下一条是 nop 或 0xCC 或该地址是某个直接 call/jmp 的目标，即视为函数体结束。
- 对下列 14 条断言逐条输出 VERDICT <编号> TRUE/FALSE 与实测值。判定必须来自你自己解码的字节，不得引用任何注释或文档结论。

## 待审断言（主会话 R208 主张）
A1 全 .text 内 capstone 打印操作数中含 " + 0xf2]" 或 " + 0xf3]" 的指令恰 25 条（注意 capstone 打印带空格），这 25 条地址集合为 0x408095 0x4dc76d 0x5de397 0x68e5d6 0x68e68c 0x68e739 0x68e861 0x6f07d9 0x6f07df 0x6f1371 0x6f138b 0x6f1391 0x6f13ab 0x6f1756 0x6f176a 0x7bd6bb 0x7bd6c6 0x7bda4a 0x7bda55 0x7be67e 0x7be68f 0x7be6b8 0x7be6c3 0x7c3712 0x7c3720。
A2 0x408080 函数体恰 11 条指令，字节区间 [0x408080,0x40809e)，指令依次为 push esi / mov esi,ecx / push 0x50 / push edx / lea eax,[esi+0xa4] / push eax / call 0x7c91d0 / add esp,0xc / mov byte ptr [esi+0xf3],0 / pop esi / ret。
A3 0x6f06e0 函数体恰 124 条指令，字节区间 [0x6f06e0,0x6f08ec)，末尾为 ret 4。
A4 0x6f06e0 体内 mov dword ptr [esi+0xec],9 位于 0x6f07c3，且体内形如 ", 9" 的常量写恰 1 处。
A5 0x6f06e0 体内 0x6f07d9 与 0x6f07df 分别写 byte [esi+0xf2],bl 与 byte [esi+0xf3],bl，且写入值 0（依据 0x6f06fd xor ebx,ebx 之后 ebx 未被改写直到这两条）。
A6 0x6f06e0 体内 0x6f07fd/0x6f0803/0x6f080a/0x6f0811 依次安装 dword [esi]=0x7f47d0、[esi+4]=0x7f47b4、[esi+8]=0x7f47ac、[esi+0xc]=0x7f47a4 四张 vftable。
A7 0x6f06e0 体内 0x6f070b 起连续 16 条（步长 6 字节）把 byte [esi+0xa4] 到 byte [esi+0xb3] 清零（写 bl）。
A8 0x7f47d0 的 RTTI：其前一个 dword 指向 COL，COL 的 TypeDescriptor 名字为 .?AVTeamTypeClass@@，且 COL 的 mdisp 字段为 0。
A9 0x7f47b4 / 0x7f47ac / 0x7f47a4 三张表经同样 RTTI 链解析出的 TypeDescriptor 名字同为 .?AVTeamTypeClass@@，mdisp 分别为 4/8/12。
A10 0x6f1357 函数体内 push 的 .rdata/.data 字符串字面量恰 11 个，且包含 AvoidThreats、IonImmune、IsBaseDefense、Script、TaskForce；该函数对 byte [esi+0xf2] 有 1 处写（0x6f138b）。
A11 0x6f1595 函数体内 push 的字符串字面量恰 33 个，包含 VeteranLevel、MindControlDecision、Annoyance、Recruiter；该函数对 byte [esi+0xf2] 与 byte [esi+0xf3] 只有读、没有写。
A12 0x7be670 体内有 2 条 idiv，除法前分别用 mov cl,byte [esi+0xf2] 与 mov cl,byte [esi+0xf3] 装载除数，并把商写 [esi+0x6c4]、[esi+0x6c8]，把两商之积写 [esi+0x6cc]。
A13 0x7bd6b0 体内用 mov ax,word [esi+0xf8] 取宽，再连续两次 imul（分别乘 byte [esi+0xf2] 与 byte [esi+0xf3]），随后 add eax,4 与 and al,0xfc，结果写 dword [esi+0x774]。
A14 0x7c3710 函数体恰 13 条，形如双 getter：把 byte [ecx+0xf2]、byte [ecx+0xf3]、byte [ecx+0x108] 各零扩展后分别写到 edx、[esp+4]、[esp+8] 指向的 int，末尾 ret 8。

## 反控要求（必须做并报结果）
N1 用同样的 " + 0xf2]" 过滤在 0x408096 上取函数体必须失败（不是指令起点）。
N2 把 A1 的过滤改成 " + 0xf99]" 必须得到 0 命中。
N3 用 A8 的 RTTI 方法解析一个随机不存在的地址 0x12345678，必须得不到 .?AV 名字。

## 额外三问（各 3 行内作答，基于实测）
Q1 0x408080 体内对 byte [esi+0xf3] 写常量 0，但从不写 byte [esi+0xf2]。0x408080 的 3 个调用点（0x72073e/0x752311/0x752afc）各自所属函数是什么？请用「回扫到最近的 vftable 槽函数」判定并报类名。
Q2 0x6f06e0 的 3 个调用点（0x6c2551/0x6f198a/0x6f1a70）各属于哪个类？
Q3 0x7f47b4 的槽数、0x7f47ac 的槽数、0x7f47a4 的槽数分别是多少（用「值为 .text 地址的最长连续 dword 前缀」统计）？

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r208/a1_audit.txt（含 14 条 VERDICT + 3 个反控结果 + 3 个回答，末尾打印 AUDIT_DONE）。
回复里只报告：14 条 VERDICT 的 TRUE/FALSE 列表，以及与你主会话主张不一致的条目编号（若全一致则写 ALL_MATCH）。
