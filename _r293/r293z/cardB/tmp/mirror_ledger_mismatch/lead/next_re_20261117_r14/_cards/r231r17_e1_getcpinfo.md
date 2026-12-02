# R231R17 E1 执行卡（只读静态取证，gamemd.exe：GetCPInfo 结构 + CP 表 0x87c958）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：禁止修改仓库任何既有文件；只允许新建或覆写 _r231_r17/e1/out.txt 一个输出文件（可另建 _r231_r17/e1/probe.py 放脚本）。
禁止启动 gamemd.exe（本机 Linux 跑不了）。禁止联网。

## 工具与红线
python3 + capstone + pefile；rg；i686-w64-mingw32-objdump。
防 OOM 硬红线：严禁对整段 .text 开 md.detail=True 一次性 md.disasm()；全段线性扫描只用 md.disasm_lite() 或 64KB 分块流式。所有命令带 timeout。数字必须实测打印，禁止预估、禁止凭记忆。

## 辅助库（直接 import，不要重写 PE 解析）
sys.path.insert(0,'_r231_r17')
import lib_r231 as L
用法：L.bytes_at(va,n) / L.dword(va) / L.u16(va) / L.u8(va) / L.cstr(va) / L.sec_of(va) / L.off_of(va)
L.extent(entry) 返回 (首VA, 末VA, 条数, 指令列表[ (addr,size,mnemonic,op_str) ])
L.cfg(entry) / L.insn_at(va)（返回该地址一条指令元组）/ L.fmt(inst) / L.e8_sites(lo,hi) 产出 (站点VA, 目标VA)
L.TEXT_VA0 / L.TEXT_VA1 / L.TEXT_VSZ_END / L.IMAGEBASE / L.DATA_VA0 / L.DATA_VSZ_END / L.md(detail=False)

## 已确立的前提（本轮不重验，直接引用）
- 0x7d36d5 是取 GetCPInfo 的宿主，CFG 124 条，唯一 ret 0x7d3859。
- 0x7d36d5 序言后第一条实事：0x7d36de lea eax,[ebp-0x14] / 0x7d36e2 push eax / 0x7d36e3 push dword ptr [0xb78840] / 0x7d36e9 call dword ptr [0x7e12d4]=GetCPInfo / 0x7d36ef cmp eax,1 / 0x7d36f2 jne 0x7d380e。
- 0x87c958 起 stride 0x30 共 5 项；0x87c950 起 4 dword = 01 02 04 08。
- 全局四槽：0xb78840 / 0xb78850 / 0xb7885c / 0xb78a64（0xb78840 与 0xb78a64 已知是同一代码页的两个别名可能性未定，本轮须给证据）。

## 任务 T1　0x7d36d5 全函数逐条反汇编
用 L.extent(0x7d36d5) 逐条打印 地址 字节hex 助记符 操作数（124 条全打）。
必须打印：CFG 条数、全部 ret 地址与字节、体内全部 call（站点VA / 形态 direct-E8 或 indirect-IAT / 目标 / IAT 槽地址）。

## 任务 T2　GetCPInfo 结构 [ebp-0x14] 逐字段读取点（本轮核心）
MSDN 结构（32 位）：typedef struct _cpinfo { UINT MaxCharSize; BYTE DefaultChar[2]; BYTE LeadByte[12]; } CPINFO;
因此 [ebp-0x14]=MaxCharSize(4B) / [ebp-0x10]=DefaultChar 起点 2B / [ebp-0xc]=LeadByte 起点 12B，栈上总跨 0x14 字节。
要求：
(a) 在 0x7d36d5 的 CFG 里找出所有以 ebp 为基址、位移落在 [-0x14,-0x01] 的指令，逐条打印 VA + 完整文本 + 该位移对应的字段名（MaxCharSize / DefaultChar[0] / DefaultChar[1] / LeadByte[i] / 跨字段 / 未对齐）。
(b) 明确判据：位移 -0x14 是 MaxCharSize；-0x10..-0x0f 是 DefaultChar；-0xc..-0x01 是 LeadByte[0..11]。逐条给出归类。
(c) 打印 0x7d370b mov al,[ebp-0xe] 与 0x7d371b lea edx,[ebp-0xd] 两条的真实位移语义：先按上面字段表算出 -0xe 与 -0xd 分别落在 DefaultChar 还是 LeadByte 的第几字节，再把这两条指令的用途写成一句话。
(d) 该结构在函数退栈后被读吗（函数体内是否有第二次 call [0x7e12d4]：打印 0x7e12d4 的 IAT 定名与该槽在体内的全部引用点）。

## 任务 T3　四槽 0xb78840 / 0xb78850 / 0xb7885c / 0xb78a64 语义
对每个槽：在 .text 里按小端 4 字节模式搜全部 imm32 出现位置（给数目 + 全部地址），再对每个位置：
- 判断该位置是否是一条指令的起点（用 L.insn_at 与该位置比较；若不等说明是立即数中段，须报告真实指令起点 VA 并改按指令起点判定）；
- 打印该位置的完整指令文本；
- 判定读还是写（写 = mov [槽],reg/imm、or/and/add [槽]、inc/dec [槽] 等；读 = mov reg,[槽]、push dword [槽]、cmp [槽],imm、作为 call dword [槽]）。
最后给每个槽一行结论：静态初值（从 PE 原始镜像读 4 字节，并给 sec_of）、读点数、写点数、能否被静态写入。

## 任务 T4　CP 表 0x87c958 五条记录逐字段展开
对 i in 0..4：base = 0x87c958 + i*0x30，打印 base 起 0x30 字节 hex，并按下列字段表解出每一字段的数值（小端）：
+0x00 dword / +0x04 dword / +0x08 dword / +0x0c dword / +0x10 dword / +0x14 dword / +0x18 dword / +0x1c dword / +0x20 dword / +0x24 dword / +0x28 dword / +0x2c dword。
判定 D1：+0x00 五个值是否互异且都像代码页号（给出十进制）；D2：每个 dword 若落在 [0x7e1000,0x87e000) 就标为"指针候选"并打印其 sec_of，否则标为"标量"；
D3：对 +0x04 起的每个"指针候选"值，打印 L.cstr 读到的字符串（上限 48 字节，若不可读就打印 NULL）。

## 任务 T5　0x87c958 的唯一 imm32 引用点 0x7d34bb 的上下文
0x7d34bb 已知是 0x87c958 的唯一 imm32 出现位置。请：
(a) 打印 0x7d34bb 真实所属指令（用 L.insn_at 前推找起点，给出起点 VA 与完整文本）；
(b) 打印该指令前后各 12 条指令（用 L.bytes_at(起点-0x40, 0x40+20) 线性解码，只保留起点及之前/之后的完整指令，并验证覆盖到起点）；
(c) 判定 0x7d34bb 所在指令与 T4 的 stride 0x30 如何配合：打印紧邻的 imul/mul/shl/lea 比例因子指令原文；
(d) 打印 0x7d3482 的 CFG 条数、全部 ret 地址，并统计 0x7d3482 体内对 0x87c958 表基的引用次数（应为 1，若不是请打印全部）。

## 任务 T6　0x7d3482 与五个子函数的关系
已知 0x7d3482 CFG 143 条、0x7d362f CFG 15 条、0x7d3679 CFG 19 条、0x7d36ac CFG 17 条、0x7d36d5 CFG 124 条。
打印 0x7d3482 体内全部 call 的（站点VA、direct-E8/indirect-IAT、目标）。并给出 0x7d362f / 0x7d3679 / 0x7d36ac 三函数各自的全部指令（分别 15/19/17 条），各用一句话写语义。
再统计全 .text 中以 E8 调用这五个入口的站点数（逐个入口给数目 + 前 10 个站点地址）。

## 任务 T7　自校验（脚本末尾必打）
打印一行 CHECKS <OK数> OK <FAIL数> FAIL，其中必须含：
1 正控：0x7d36d5 首 3 字节等于 55 8b ec。
2 正控：0x7d36d5 CFG 条数等于 124。
3 正控：0x7d36d5 唯一 ret 为 0x7d3859（打印全部 ret 地址）。
4 正控：0x7d36e9 的 6 字节等于 ff 15 d4 12 7e 00。
5 正控：0x87c958 起 go 三个 dword = a4 03 00 00 / 60 82 79 82 / 21 00 00 00。
6 正控：0x87c950 起 4 个 dword = 1 / 2 / 4 / 8。
7 反控：0x87c948 起 8 字节应等于打印值，且 0x87c958 不在 0x87c948 区间内（即 0x87c950+0x10 = 0x87c960 != 0x87c958 时判 PASS，否则说明重叠并 FAIL）。
8 反控：0x87c958 的 imm32 引用数为 1（打印实测值）。
把每个断言的实测值与期望值都打印出来，FAIL 的项必须写明差在哪。

## 交付
全部证据落 /home/t628/projects/ra2-campaign-forge/_r231_r17/e1/out.txt。
最后回复只报告：T1 CFG 条数/ret 数/call 数；T2 字段归类条数（每种几处）+ -0xe/-0xd 一句话；T3 四槽各自的静态初值/读点数/写点数；T4 五条记录的 +0x00 十进制值与指针候选个数；T5 0x7d34bb 真实指令文本 + 比例因子指令文本；T6 五个入口的 E8 站点数；CHECKS 行原文。
