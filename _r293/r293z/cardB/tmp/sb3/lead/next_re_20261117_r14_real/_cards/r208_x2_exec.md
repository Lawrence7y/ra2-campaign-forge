# R208 X2 执行卡（hy4，取证脚本实测；只读仓库，只写一个输出文件）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：不得修改仓库任何文件；只写 _r208/x2_exec.txt 一个输出文件。禁止启动 gamemd.exe（本机不跑动态）。

## 通用规则（硬性）
- 只用一条 bash 命令完成全部取证并把结果 tee 到 _r208/x2_exec.txt，末尾打印 X2_DONE。
- 公共解析：sys.path.insert(0,'_r185')；import pe185 as P。可用 P.RAW 全文件字节、P.r2o(va) 取文件偏移、P.B['.text'] 取段 dict（键 lo/hi_file/rawptr/rawsize）、P.where(va)、P.cstr(va,n)、P.dw(va)。
- 反汇编：from capstone import Cs,CS_ARCH_X86,CS_MODE_32；md=Cs(CS_ARCH_X86,CS_MODE_32)。
- 防 OOM 硬红线：全段 .text（约 4 MB）扫描只准用 md.disasm_lite() 并且按 64 KB 分块流式迭代、逐块丢弃；绝不允许对整段一次性 md.disasm() 或 md.detail=True。仅对命中的少数地址单独用 md.disasm 取 detail。
- 函数体尾部判定（统一口径）：从起点顺序解码，遇到 ret/ret imm 之后，若下一条是 nop 或 0xCC 或该地址是某个直接 call/jmp 目标，即判定函数体结束；先按此口径实现函数 body(start) 再使用。
- 输出要求：每条断言给出实测值（地址、字节十六进制、指令文本），不得只给结论。

## 任务（全部实测，不许引用文档或历史轮次结论）

T1 函数 0x7be670：报告体条数与 [起,止) 区间；报告体内对 [esi+0x6c4]、[esi+0x6c8]、[esi+0x6cc] 三处的全部写站点地址与写入寄存器/立即数。

T2 0x7be670 的分派键：报告把 byte [esi+0xf2] 与 byte [esi+0xf3] 拼成 ecx 的那两条指令的地址与字节；报告随后的 sub/je/jne 序列如何把键 0x402 与 0x404 分流到 0x7be7d0 与 0x7be728（给出 sub 立即数与目标地址）。

T3 分支 0x7be7d0 与分支 0x7be728 各自的完整体（条数 + 区间），并列出两支体内所有形如 mov dword ptr [esi+0x784],imm32 与 mov dword ptr [esi+0x788],imm32 的写站点（地址 + 偏移 + 立即数），按出现顺序编号。

T4 判定两支的分支条件各来自哪个字节：列出 0x7be7d0 体内读取的 byte 偏移（例如 +0x108、+0xea）与判定用的 test/cmp 指令，以及 0x7be728 体内同样的信息。明确指出两支是否读取同一个字节 +0x108。

T5 函数 0x7be940（六参分派器附近）：报告体条数与区间，并列出其体内所有以 [esi+0x6c?] / [reg+0x6c4] / [reg+0x6c8] / [reg+0x6cc] 形式出现的读写站点（地址 + 指令文本）。

T6 全段流式扫描 .text，统计三条正则的命中数并分别给出「按访问宽度」的分布：
    (a) 操作数中含 + 0x6c4] 的指令；
    (b) 操作数中含 + 0x6c8] 的指令；
    (c) 操作数中含 + 0x6cc] 的指令。
    对每条命中标注 byte ptr / word ptr / dword ptr / 无 ptr（lea 形如 [esi + 0x6c4] 归为 lea）。报告 dword ptr 写站点（mov/cmp/test 中 mov 且左操作数是内存）的总数与地址清单（若超过 40 条只给总数与前 40 条）。

T7 在地址区间 [0x7be400,0x7c4000) 内（同一解码器簇）单独统计 T6 三条的命中数与地址清单。

T8 函数 0x6f1090（TeamTypeClass 槽[25]）：报告体条数与区间；列出体内对 byte [esi+0xf0] 和 byte [esi+0xf5] 的读写站点（地址 + 指令），并明确回答「是否触及 +0xf0」「是否触及 +0xf5」。

T9 函数 0x6f1550（TeamTypeClass 槽[26]）：同 T8，报告体条数与区间 + 对 byte [esi+0xf0]、byte [esi+0xf5] 的站点与是/否。

T10 函数 0x6f06e0 体内：列出对 byte [esi+0xf0] 与 byte [esi+0xf5] 的写站点（地址 + 指令 + 当时源寄存器），并报告该体内 xor ebx,ebx 的地址、以及其后再无对 ebx 的写入（若存在写入则列出地址）。

T11 函数 0x7bd6b0：报告体条数与区间；列出体内对 [esi+0x76c]、[esi+0x770]、[esi+0x774]、[esi+0x778] 的全部读写站点（地址 + 指令）；并列出体内所有 imul 指令的地址与操作数。

## 反控（必须做并报结果）
N1 用 T1 的同一 body() 对 0x7be672 取函数体（该地址是 mov esi,ecx 指令的中段）必须得到与 0x7be670 不同的起点或报「非指令边界」。
N2 把 T6(c) 的偏移改成 0x6dc 时必须得到与 0x6cc 不同的命中数（若相同要明确说明）。
N3 对 T8/T9 用一个必定不存在的偏移 0xef 做同样的扫描，必须 0 命中。

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r208/x2_exec.txt。
回复里只报告：T1 三条写站点、T3 两支槽写入清单（地址+立即数）、T4 是/否同字节、T8/T9 的四个是/否、T11 的四偏移站点数 + imul 条数，以及三个反控结果。
