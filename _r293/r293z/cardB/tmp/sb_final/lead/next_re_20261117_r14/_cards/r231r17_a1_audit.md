# R231R17 A1 跨家族只读审计卡（deepseek 只读，禁止写仓库）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：禁止修改或新建仓库任何文件。你的结论只写在最终回复里（或按需写 /tmp 下临时文件）。
禁止启动 gamemd.exe。禁止联网。禁止追查 harness / server.py / re_guardian.py / re-tool 源码。

## 取证工具（必须复用，不要重写 PE 解析）
python3 + capstone + pefile。sys.path.insert(0,'_r231_r17')；import lib_r231 as L
可用：L.bytes_at(va,n) / L.dword(va) / L.u16(va) / L.u8(va) / L.sec_of(va) / L.off_of(va) / L.cfg(entry) / L.extent(entry) / L.insn_at(va) / L.fmt(inst) / L.TEXT_VA0 / L.TEXT_VA1
端序：小端。IAT dword 是 RVA 不是 VA（R227 已定，勿再犯）。
指令所有者判定：用 _r228_r17/endmap.pkl（tuple，[0] 是 dict: 起点VA -> 前一字节）做起点集合，然后对 disp32 hit 反查"某起点 a 使 a+size >= hit+4"。
防 OOM：禁止对整段 .text 开 detail=True；只用 disasm_lite 或分块。命令带 timeout。

## 待核结论（逐条给 TRUE / PARTIAL / FALSE + 你自己的实测数字）
每条都必须你亲手跑命令复算，禁止只引用主会话数字。

C1. 0x7d36d5 的 GetCPInfo 输出结构基址是 ebp-0x14，按 MSDN CPINFO 布局（MaxCharSize 4B / DefaultChar 2B / LeadByte 12B，共 18B）：
    -0x14..-0x11 MaxCharSize、-0x10..-0xf DefaultChar、-0xe..-0x3 LeadByte[0..11]。
    请验证：0x7d36de lea eax,[ebp-0x14] 是否把该地址作为 GetCPInfo 第 2 参；0x7d370b mov al,[ebp-0xe] 是否 = LeadByte[0]；0x7d371b lea edx,[ebp-0xd] 是否 = LeadByte[1]。并报告 0x7d36d5 体内是否存在默认字段 DefaultChar 的任何读取。

C2. 0x7d36d5 用 LeadByte 表构造 256 项 DBCS 前导字节标记表：[ebp-0x114..-0x15]（256 字节），先全填 al（循环 0x7d36ff..0x7d3709，上界 esi=0x100），再 [ebp-0x114]=0x20，再以 LeadByte 六对区间循环（edx 从 -0xd 起每轮 +2，取 [edx] 为上界、[edx-1] 为下界，用 0x20202020 填 [ebp+eax-0x114]）。
    请验证：填充目标基址、填充值、步长 +2、区间对数上界（最多 6 对）、以及"下界取 [edx-1]"这一读法。

C3. 0x7d3482 是代码页设置器主函数（CFG 143 / 唯一 ret 0x7d362e），流程：
    加锁 0x19 → 0x7d362f 解析伪代码页 → 若 CP 未变直接返回 → 线性扫静态表 0x87c958（stride 0x30，上界 0x87ca48，jl 不含等号）→ 命中走静态表臂 / 未命中走 GetCPInfo 动态臂 → 分别写 0xb78840(cur_cp)、0xb7885c(DBCS 使能)、0xb78a64(DBCS 默认 LCID)、0xb78850(12 字节块) → 最后调 0x7d36d5 重建 mbctype 表与 case 映射表。
    请逐项验证并给出关键站点字节。

C4. 静态表 0x87c958 五项，+0x00 是代码页号，实测 932/936/949/950/1361，严格升序；+0x08 是 0x21/0x20/0x20/0x1a/0x20；+0x10/+0x18/+0x20/+0x28 各 8 字节，是 4 组「起止成对」的字节区间表，全零对表结束。
    实测：CP932 的 +0x20 组 = (0x81,0x9f)+(0xe0,0xfc)，+0x28 组 = (0x40,0x7e)+(0x80,0xfc)；
    CP1361 的 +0x20 组 = (0x81,0xd3)+(0xd8,0xde)+(0xe0,0xf9)。
    请验证这三组数字，并报告 +0x04 到底是什么（提示：0x82798260 / 0xa3daa3c1 / 0xa2e4a2cf / 0xda5eda51 这些值看起来像 4 个打包字节区间，请按「两两字节对」重新解释并给结论）。

C5. 静态表臂把表项 +0x04 起 12 字节用 3 条 movsd 拷到 0xb78850（0x7d35ad lea esi,[esi+0x87c95c] + 0x7d35b1 mov edi,0xb78850 + 三次 a5）。
    请验证：lea 偏移 0x87c95c 是否 = 表项基址 + 4；三条 movsd 的实际地址；0xb78854 / 0xb78858 在 .text 内 imm32 引用数是否为 0。

C6. mbctype 表 0xb78960 共 257 字节（0x40 dword + 1 字节），基址引用 3 次全为 mov edi,0xb78960 清零目的；位表在 0xb78961 起（即 mbctype[0] 是保留字节，按 1 基索引）。
    位写入点实测 7 处：0x7d352d 或 0x04、0x7d3575 或 dl（dl 来自旗标表 0x87c950 = {1,2,4,8} 按子表索引取）、0x7d35cf 或 0x08、0x7d37d3 或 0x10、0x7d37ee 或 0x20、0x7d381f 或 0x10、0x7d383d 或 0x20。
    读点实测 19 个 hit，全有 endmap 所有者：7 个 or + 11 个 test byte,4 + 1 个 test byte,cl。
    请验证上述 7/11/1 三个数与 19 总数，并指出 0xb78961 与 0xb78960 是否可能被同一条指令以不同位移访问（打印反例或确认无）。

C7. 0x7d3679 是「代码页 -> 默认 LCID」五臂映射：先 sub eax,0x3a4，再依次 sub 4 / sub 0xd / dec，命中返 0x411 / 0x804 / 0x412 / 0x404，未命中返 0。
    请验证五条 mov eax,imm32 的立即数与分支条件字节。

C8. 0x7d385a 是 5 条指令的访问器：mov eax,[0xb7885c] → neg → sbb → and eax,[0xb78840] → ret，语义为「DBCS 未使能返回 0，使能返回当前代码页」。请验证三条算术指令的恒等式（用 0/1/其它值代入说明），并确认体内无 call。

C9. 0x7d9729（CFG 117 / 唯一 ret 0x7d9871）是 GetStringType 包装器：用 0xb78568 三态（0 未测 / 1 ANSI / 2 宽）在首次调用时试 GetStringTypeW（IAT 0x7e1320）再试 GetStringTypeA（IAT 0x7e131c）；宽路直转 W，ANSI 路经新分配宽缓冲 + 二次 W 调用。
    请验证：形参上界是否到 [ebp+0x20]（7 个 dword）、0xb78568 的写点是否为 0x7d9793、0x7e1320 与 0x7e131c 各 2 次调用、SEH 注册 0x7d9733 push 0x7cc1d4。

C10. 负控（必须各给实测值）：
   N1 0x87c948..0x87c94f 应全 0。
   N2 0x87c958 的 imm32 引用数应为 1（站点 0x7d34bb 是立即数中段，真实指令起点 0x7d34ba）。
   N3 0x7d3482 的静态表臂 0x7d3537..0x7d35bf 内不得出现对 [0x7e12d4] 的调用。
   N4 0x7d36d5 体内 GetCPInfo 应只调 1 次；LCMapStringW / LCMapStringA 经 0x7d10c2 各 2 次。

## 交付格式
逐条 C1..C10 给出：判定（TRUE/PARTIAL/FALSE） + 你实测的关键数字与地址 + 一句话理由。
若某条你无法复算，明确写 UNKNOWN 并说明卡在哪一步，不要猜测。
最后给一行总计：TOTAL TRUE=<n> PARTIAL=<n> FALSE=<n> UNKNOWN=<n>。
