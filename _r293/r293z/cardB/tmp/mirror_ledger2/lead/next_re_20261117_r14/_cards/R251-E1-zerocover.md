# R251-E1 独立复现：327 个零安装覆盖类的二分（171 全不materialise / 156 曾在别处出现）

角色 exec。只读 + 独立重算，不改任何既有文件。全部产物写入 /home/t628/projects/ra2-campaign-forge/_r251_r17/e1/。

## 背景（只作定位，不要照抄结论）
gamemd.exe（PE32，基址 0x400000，路径 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe）。
RTTI 层已解出：954 个类各有 BCA（BaseClassArray），每条记录 24 字节，字段 rd32(rec+0)=pTD、+4=ncont、+8=mdisp、+0xc=pdisp、+0x14=attr。
COL（CompleteObjectLocator）每条记录指向一个 CHD（+0x10），CHD+8=BCA 槽数、+0xc=BCA 地址。
1214 个 vtable 地址（vftable VA），每个 vtable 属于一个 COL 位置，即 (类 td, mdisp)。

可直接复用：在 python3 里执行
    import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
    from m1_common import *
即可得到 VTS（COL 地址 -> vtable 列表）、COLS（COL 地址 -> dict，含 td/mdisp）、P（td -> dict，含 recs/name/chd）、nm(td)、rd32、pick、bcds、CL、NOFIT。
claim 映射的构造方式：对 COLS 里每个 COL c 和它在 VTS[c] 里的每个 v：claim[v] = (COLS[c]['td'], COLS[c]['mdisp'])。

## 要独立复现的六个数（全部要你自己从 PE 字节算，不许抄卡面）
S1 全段 .text 线性反汇编的指令总数 = 1150117。
   要求用 capstone Cs(CS_ARCH_X86, CS_MODE_32)，disasm_lite，按 64KB 分块流式迭代，严禁对整段 .text 开 detail=True 或一次性 md.disasm（会 OOM）。
S2 立即数属于 1214 个 vtable 且目标是单基址内存写 "mov dword ptr [reg(+/-D)], <vftable imm>" 的条数 = 4277。
S3 上述 4277 条里，基址寄存器属于 {eax,ebx,ecx,edx,esi,edi} 的 = 3216 条，属于 {esp,ebp} 的 = 1061 条。
S4 对象寄存器 3216 条中，写位移 D 恰好等于该 vtable 自己 claim 的 mdisp 的 = 3009 条，即 93.56%。
S5 只算对象寄存器、且 D==claim 的 vtable 去重后，覆盖的位置数 = 850 / 1214 = 70.02%；
   按类聚合（一个类的全部 vtable 位置都被覆盖 / 一个都没有 / 部分有）= 623 / 327 / 4。
S6 二分：对上面 327 个"一个位置都没被覆盖"的类，
   - 其中 171 个类的全部 vtable 地址在整段 .text 的任何指令操作数里出现次数为 0（即从未被 materialise）；
   - 其中 156 个类至少有 1 个 vtable 地址在 .text 里出现过，但从未以 claim 的位移被写过。

## 必备的正反控（必须自己实现并在结果里报数）
C1 指令数定位：报出 .text 的 VA 起点、VirtualSize、PointerToRawData，和你的指令数。若你的指令数不等于 1150117，如实报你的数和差异原因，不要调参凑数。
C2 反向控（措辞控制）：把 claim 映射里的 mdisp 全部 +4（即故意错位一个槽），重算 S4 的命中数，它必须明显下降（预期 3009 -> 1000 以下量级）。报出实际值。
C3 基率控：从 .rdata 随机取 200 个 4 字节对齐的 dword 当"假 vftable"，统计它们在 .text 指令操作数里出现次数为 0 的比例。
   卡面参考值：194/200 = 97.0%。若你的值差很多，如实报并解释（例如你随机取到了不可执行/非对齐区域）。
C4 置换控：把每个类的 vtable 集合整体换给另一个随机类，重算 S5 的按类聚合（623/327/4），它必须明显退化。报出实际值。

## 输出纪律
- 一条命令跑完一轮，不要把一个数拆成多次单点命令。
- 全部数字如实报，包括与卡面不一致的。不许为了让结果对上而改判据。
- 把脚本写成 /home/t628/projects/ra2-campaign-forge/_r251_r17/e1/e1_repro.py，结果写 e1_result.txt。
- 单条命令必须带 timeout（建议 timeout 1500）。
- 结束时确认没有残留进程：pgrep -f _r251_r17/e1 应为空。

## 结果回报格式
逐条列 S1..S6 的实测值与卡面值、PASS/DIFF；逐条列 C1..C4 实测值；最后一行写 CONFIRM 或 REJECT 及一句理由。
