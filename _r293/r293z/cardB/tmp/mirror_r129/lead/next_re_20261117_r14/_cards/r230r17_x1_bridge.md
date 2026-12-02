# R230R17 X1 执行卡（只读静态取证，gamemd.exe，桥函数 0x7d10c2）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：禁止修改仓库任何文件；只允许写 _r230_r17/e1/out.txt 一个输出文件。
禁止启动 gamemd.exe（本机是 Linux，跑不了）。禁止联网。

## 工具与红线
python3 + capstone + pefile；rg；i686-w64-mingw32-objdump。
防 OOM 硬红线：严禁对整段 .text 开 md.detail=True 一次性 md.disasm()；全段线性扫描只用 md.disasm_lite() 或 64KB 分块。所有命令带 timeout。数字必须实测打印，禁止预估、禁止凭记忆。

## 可用辅助库（直接 import，不要重写 PE 解析）
sys.path.insert(0,'_r230_r17')
import lib_r230 as L
用法：L.bytes_at(va,n) / L.dword(va) / L.cstr(va) / L.extent(entry) 返回 (首VA, 末VA, 条数, 指令列表[ (addr,size,mnemonic,op_str) ]) / L.cfg(entry) / L.insn_at(va) / L.fmt(inst) / L.e8_sites(lo,hi) 产出 (站点VA, 目标VA) / L.TEXT_VA0 / L.TEXT_VSZ_END / L.IMAGEBASE / L.DATA_VA0 / L.DATA_VSZ_END。
L.md 是 Cs(CS_ARCH_X86, CS_MODE_32) 且 detail=False。

## 任务 T1　IAT 定名（IAT dword 是 RVA，不是绝对地址）
用 pefile 解析导入表，打印下列槽的 (dll, name)：
0x7e11c4 / 0x7e124c / 0x7e12a8 / 0x7e12b0 / 0x7e127c / 0x7e11e4 / 0x7e11e8 / 0x7e11ec / 0x7e11f4
另：0x87c2a0 是否在导入表里（是/否）。

## 任务 T2　0x7d10c2 全函数逐条反汇编
用 L.extent(0x7d10c2) 取 CFG，逐条打印 地址 字节hex 助记符 操作数。
必须打印：
(a) CFG 指令条数、唯一 ret 的地址与字节；
(b) 体内全部 call 的 (站点VA, 形态, 目标)。形态分两种：direct-E8（目标为立即数地址）与 indirect-IAT（操作数是 dword ptr [槽]），indirect 要给出槽地址与 T1 定名；
(c) 体内每个 jcc/jmp 的 (站点VA, 助记符, 目标VA)，标出哪些目标落在 CFG 之外（即跳到别处或跳空）。

## 任务 T3　SEH 面
打印 0x7d10c5 / 0x7d10c7 / 0x7d10cc / 0x7d10d1 / 0x7d10d8 / 0x7d10e5 / 0x7d1252 / 0x7d1255 / 0x7d1258 这 9 条指令的完整文本。
打印 .rdata 处 0x7f98f0 起 12 字节、0x7f98fc 起 12 字节，各按 3 个小端 dword 解读并给出数值。
判定：0x7f98f0 与 0x7f98fc 是不是 MSVC scope table 条目（形如 {EnclosingLevel=-1, FilterFunc, HandlerFunc}）。分别指出 FilterFunc / HandlerFunc 两个地址。
再把这两个 handler 地址当函数入口，用 L.extent 反汇编，各打印全部指令，并判定它们是否落在 0x7d10c2 的 CFG 之内（在/不在）。

## 任务 T4　0x7d10c2 的 6 个 E8 调用点上下文
先用 L.e8_sites 全 .text 扫出目标恰为 0x7d10c2 的全部站点（打印站点数与每个站点VA）。
对每个站点取上下文：blob = L.bytes_at(site-0x60, 0x60+5)，用 L.md.disasm_lite(blob, site-0x60) 线性解码，只保留地址恰好小于 site 的最后 30 条指令（必须验证解码序列完整覆盖到 site 且 site 本身是其中一条的起点；若覆盖不到就改为 site-0x40 或 site-0x28 重试，并在输出里注明用了哪个窗口）。
对每个站点用「push 压栈计数」模拟实参：判定 call 前压了几个 dword（含 push imm / push [ebp+x] / push reg），并列出这 6 个（或 n 个）实参各自的源码形式（形如 ebp+0x8 / ebp+0xc / 0x0 / 寄存器 ebx / 立即数 0x100）。
最后打印每个站点「距站点最近的 mov eax,imm32」的立即数值。

## 任务 T5　0x7d10c2 内部真正的分配器
打印 0x7ca650 的全部指令（L.extent），并判定它是 alloca 探针 / chkstk / 还是别的（给出判定依据：是否出现 cmp eax,0x1000、sub ecx,0x1000、test dword ptr [ecx],eax、mov esp,ecx 之类）。
统计全 .text 中以 E8 调用 0x7ca650 的站点总数（打印数目与前 10 个地址）。

## 任务 T6　0x7ca650 下游 0x7d12e6
打印 0x7d12e6 的全部指令，判定它的语义（提示：它读 [esp+4] 与 [esp+8]，返回长度），并指出返回值在两个分支上分别是「差」还是「上界」。统计 E8 调用 0x7d12e6 的站点数。

## 任务 T7　状态槽 0xb782cc
在 .text 范围内用字节 find 找出 4 字节小端 0x000000b782cc 模式（即 cc 82 b7 00）的全部出现位置，打印每个位置VA + 它所属指令的完整文本 + 该指令是读还是写。
判定 0xb782cc 一共被写入几次、写入的值分别是什么（写出指令立即数）。

## 任务 T8　自校验（脚本末尾必打）
打印一行 CHECKS <OK数> OK <FAIL数> FAIL，其中必须含：
1 正控：0x7d10c2 首 3 字节等于 55 8b ec。
2 正控：0x7d10c2 CFG 条数等于 177。
3 正控：0x7ca650 首 2 字节等于 51 3d。
4 反控：0x7f98e8 的前 4 字节全为 0（打印实测 hex）。
5 反控：0x7d10c2 体内不存在 ret 之外的函数出口（打印你在 CFG 里找到的全部 ret 地址）。

## 交付
只写 /home/t628/projects/ra2-campaign-forge/_r230_r17/e1/out.txt（全部证据落这个文件）。
最后回复里只报告：T1 的 9 个名字 + 0x87c2a0 是否导入；T2 的 CFG 条数/唯一 ret/call 明细条数；T3 两个 handler 地址与是否在 CFG 内；T4 六站点实参表；T5 性质判定 + 站点数；T6 语义判定 + 站点数；T7 写次数与写入值；CHECKS 行原文。
