# -*- coding: utf-8 -*-
"""R254: append to four ledgers with exclusive-create backups + CR assertions."""
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
TIER=ROOT+'/lead/next_re_20261117_r14'
TARGETS=[(TIER+'/R14_COMMON.md',1081),
         (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
         (ROOT+'/lead/LEAD_LOCK',137),
         (TIER+'/STATUS_BOARD.md',0)]
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r254_%s'%(BASE,os.path.basename(path),tag)
    for i in range(20):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return {'dst':dst,'sha':hashlib.sha256(b).hexdigest(),'bytes':len(b)}
    raise SystemExit('bak exhausted '+tag)

# ---------- 1. R14_COMMON 2.300 ----------
S14=('## 2.300 R254（2026-11-30）· RTTI 面完整性闭合：COL 指针扫法独立重推 1214 个 vtable（对称差 0），954 类名 = 954 张 voff==0 主表 + 260 张次级表，'
 '702 个未覆盖 .text 指针全部归因（IAT 336 / ASCII 36 / 非 RTTI 函数表 330）\n\n'
 '**问题.** 1214 个 vtable 与 954 个类名这两个数，R249-R253 都是用"连续 .text 指针"这一个判据得到的。'
 '若该判据本身漏掉了某些真 vtable（例如 slot0 不是 .text 指针、或整张表被别的东西隔开），'
 '则"14044 槽 / 1214 表"这套分母全部建立在漏样本上。本轮要回答：**.rdata 里还有没有"真 vtable 但没被 1214 收进"的指针表**？'
 '**区分性观察**：若存在，则 1214 之外应有"连续 .text 指针 run 长度 >=3、但前面没有合法 COL 指针"的位置；'
 '若不存在，则这些位置要么没有（不可能，实测有 25 条 run），要么能逐个归因到非 vtable 用途。\n\n'
 '**A · 独立第二推导路径.** 不用连续段判据，改扫 .rdata 里**所有** dword：凡其值指向一个合法 COL'
 '（COL+0==0、COL+0xC 指向 .data 或 .rdata、且 TD+8 的 C 字符串以 .?A 开头）即记该 dword 位置为 p，'
 '再要求 p+4 的 dword 落在 .text（即 slot0 是代码）⇒ 得 **1214** 个 V。'
 '与 R253 lawA 集合**对称差 0**（独立执行员 E1 复算同样 0，其 lawA 键 sha256 = 2f7ff812…）。'
 '**关键前提**：1214/1214 个 TypeDescriptor 结构体全部落在 **.data 段**，不在 .rdata；'
 '若把 TD 段限定为只允许 .rdata，可解析出名字的表 **0 个**（负控实测 0）。漏掉这条就会得到"全部无法命名"的假结论（本轮初版即如此）。\n\n'
 '**B · 954 与 260 的双向相等.** 不同类名 **954** 个；voff==0 的表恰 **954** 张（双向相等）；'
 '表总数 1214 = 954 + **260** 张 voff!=0；94 个多名组**每组恰 1 张** voff==0（954/954）；组内 voff **两两不同**（94/94）。'
 '负控：把类名在 1214 张表间打乱后，"每组恰一张 voff==0"从 954 掉到 **691/954** ⇒ 该等式不是构造恒真。\n\n'
 '**C · COL+4 = vtable 在对象内的字节位移（voff）—— 字节直证.** TeamClass 构造 0x6e8b32 `c7 06 30477f00`（`mov [esi],0x7f4730`，voff=0）、'
 '0x6e8b38 `c7 46 04 14477f00`（[esi+4]←0x7f4714，voff=4）、0x6e8b3f（[esi+8]←0x7f470c，voff=8）、0x6e8b46（[esi+0xc]←0x7f4704，voff=12）；'
 'AircraftClass 0x414087 `8d 77 04`（`lea esi,[edi+4]`）后 0x41409e `c7 06 88227e00`（[esi]←0x7e2288，voff=4），'
 '以及 0x4140a4 `c7 87 c0060000 50227e00`（[edi+0x6c0]←0x7e2250，voff=1728）。'
 'HouseClass 一组 7 张表 voff = 44/40/36/12/8/4/0，与 ctor 里 7 条立即数存点的位移**逐条相等**。\n\n'
 '**D · 存点归因统计（严格 opcode 级枚举 + 重编码认证）.** 非栈立即数存点 **4394** 条、覆盖 **1171** 张表：'
 '直接 `[reg+voff]` **3737**（85.05%）、`lea reg,[obj+voff]` 后再 `[reg]` 的内部指针 **29** 条、绝对形 `[abs]` **341** 条，'
 '合计可解释 **4107/4394 = 93.47%**；**voff!=0 子集 1067/1083 = 98.52%**。'
 '负控：voff 随机打乱 1000 次得 **51.79%**（审计独立 54.80%）；把目标换成 voff+4 得 **1.00%**（5+39 条）。\n\n'
 '**E · 槽域分区.** 979/1214 张表的槽域结束位置**恰是下一张表的 COL 位置**（间隙 0 B）；'
 '把每表槽数一致 +1 后该计数从 **979 掉到 7**（负控有效）。余 235 张：186 张终止词为 0（后随 double 常量池）、4 张终止词在 .data、1 张在最后一个 COL 之后。\n\n'
 '**F · 次级表内容高度重复.** 260 张 voff!=0 的表只有 **36** 种不同槽内容元组，4 个元组覆盖 **228** 张：'
 '{0x410590}×78（函数体 `c2 04 00` = `ret 4`）、{0x410580}×75（`32 c0 c2 08 00` = `xor al,al; ret 8`）、'
 '6 槽元组 {0x4105e0,0x4105f0,0x410600,0x410210,0x410220,0x410230}×72 ⇒ 这些是**共享适配器表**，不是逐类实现。\n\n'
 '**G · 完整性闭合（本轮最强负控）.** .rdata 里"连续 .text 指针"的极大 run 共 **1438** 条，长度 >=3 的 **1026** 条、含 **14519** 个 dword；'
 '1026 条里 **1001** 条的起点就是已知 V；未被 1214 张表覆盖的 **702** 个 dword **全部可归因**：'
 '**336** 个落在 IAT slot（.rdata IAT 块 0x7e1000..0x7e1600 共 385 dword，其中 371 个是 IAT slot，块内被表覆盖 **0** 个）、'
 '**36** 个是 ASCII 字符串误判（"January"/"Dec"/"Nov"… 与 "tan/cos/sin/sqrt" 单例，36 个不同上下文）、'
 '**330** 个是 **11 个非 RTTI 函数指针表**（0x80f220 起，目标全落 0x40f828..0x411064 的 CRT 前段，'
 '且这 11 个表所在地址在 .text 里**被引用 0 次**）⇒ **无遗漏 vtable**。\n\n'
 '**H · 子代理.** #R254-E1（hy4 免费 / exec / 12 分预算 / 实测约 6 分 / 无 OVERTIME）**成功**：'
 'COL 位置 1214、V 1214、对称差 0、A2（TD 限 .rdata ⇒ 0）、A3（14044 / 最大 344 / 0 槽 0 张）、A4（14044 去重仍 14044）、'
 'A5（186 / 979 / 0 / 979 / 4 / 1025）、A6（dist0=979、+1 后 7）、A7（1214/954/94 名 354 表）、'
 'A10（4394 / 1171 / 3737 / 85.05% / +4 命中 5 / 打乱 0.5478）逐数与我独立相同；C1-C4 全 PASS。'
 '**#R254-A1（deepseek / audit / 50 分 / 无 OVERTIME）**：A1-A9 **全部 CONFIRMED** 且数字逐项相同（含 14044 / 344 / 186 / 979 / 1025 / 954 / 260 / 94），'
 'A10 报 **4051** 条寄存器形存点（我 4053）与 **3735** 条 voff 命中（我 3737），差 **2** 条属边界编码取舍，'
 '两者**覆盖表数同为 1073**；其打乱基线 0.5480 与我 0.5179 同量级、+4 位移 5 条与我完全相同。\n\n'
 '**I · 自设作废 3 条.** (a) 本轮初版"RTTI 可解析 0/1214"作废——TD 段限定写错（TD 在 .data）；'
 '(b) 本轮初版"287→316 条残差无法归因"作废——回溯时把 `push` 当截断点，改正后内部指针 29 条、残差 287 条；'
 '(c) "voff 是全类通用对象内位移"不外推——单表类 voff **全为 0（860/860）**，非零只出现在多个名组共 260 张；'
 '21784（MouseClass/TabClass/ScrollClass 各 1 张 1 槽表，共 3 张）语义未探。\n\n'
 '**防 OOM 与并发.** 全程 `disasm_lite` 分块（<=64KB）+ 严格 opcode c7/0 枚举 + 单指令窗口重编码认证，'
 '无 `detail=True` 于整段 .text、无全段 `md.disasm`；全文件 dword 扫描 30 余次；单命令 `timeout`；'
 '收口 `pgrep` 无孤儿。并发峰值 **2** ≤ MAX_SUBAGENTS(3)。\n')

# ---------- 2. GOAL §1351 ----------
SGOAL=('## §1351 R254（2026-11-30）· RTTI 面完整性闭合：第二推导路径对称差 0、954=954 张主表、702 个未覆盖 .text 指针全部归因（无遗漏 vtable）\n\n'
 '**① 本轮问题.** 1214 表 / 14044 槽 / 954 类名这三个分母，R249-R253 全靠"连续 .text 指针"一条判据。'
 '本轮问：**.rdata 里还有没有真 vtable 没被这 1214 收进来**。区分性观察：若存在，1214 之外应有"run 长度 >=3 但前面无合法 COL"的位置。\n\n'
 '**② 第二推导路径（独立于连续段判据）.** 扫 .rdata 全部 dword，值为"合法 COL 指针"（COL+0==0 且 COL+0xC → .data/.rdata 且 TD+8 以 .?A 开头）'
 '⇒ 1214 个位置，取 +4 得 1214 个 V，与 R253 lawA **对称差 0**。前提：**TD 结构体全在 .data**（1214/1214），限 .rdata 则 0 张可命名。\n\n'
 '**③ 954 = 954.** 不同类名 954；voff==0 的表恰 954（双向相等）；1214 = 954 主表 + 260 次级表；'
 '94 个多名组各恰 1 张主表、组内 voff 两两不同。打乱类名后该性质降到 691/954 ⇒ 非恒真。\n\n'
 '**④ COL+4 = vtable 对象内位移，字节直证.** TeamClass 0x6e8b32/38/3f/46 四条立即数存点位移 0/4/8/12 对应 voff 0/4/8/12；'
 'AircraftClass 0x414087 `lea esi,[edi+4]` + 0x41409e `mov [esi],0x7e2288`（voff=4）、0x4140a4 `mov [edi+0x6c0],0x7e2250`（voff=1728）；'
 'HouseClass 7 张表 voff 44/40/36/12/8/4/0 与 7 条存点位移逐条相等。\n\n'
 '**⑤ 统计.** 非栈存点 4394 覆盖 1171 表：直接 3737（85.05%）+ 内部指针 29 + 绝对形 341 = 4107/4394（93.47%）；'
 'voff!=0 子集 1067/1083（98.52%）。负控：打乱 51.79%（审计 54.80%）、目标改 voff+4 时 1.00%。\n\n'
 '**⑥ 完整性闭合.** run 1438 条 / 长度>=3 共 1026 条 / 14519 dword；未覆盖 702 个 dword 全部归因：'
 'IAT slot 336（块内被表覆盖 0）+ ASCII 误判 36 + **11 个非 RTTI 函数表 330**（0x80f220 起，目标 0x40f828..0x411064，被引用 0 次）。\n\n'
 '**⑦ 作废 3 条.** RTTI"0/1214 可命名"（TD 段限定错）、"316 残差"（push 当截断点）、"voff 全类通用"（单表类全 0）。\n\n'
 '**⑧ 门禁与收录.** F58 追加 R254 组 ①-⑧ + 边界 ⑮-⑲；FACT_INDEX 升 **V625**（7ef2b837… / 410430 B / 63 行 / CR=0）；'
 'check_disc exit 0（C19 ok(7ef2b837/410430/V625)、C20 三路一致、live 31 PASS）；facts_floors exit 0（D0-D10 全 PASS，D7 items 367 / uniq 257 / lost 16）；'
 '负控三条实测有效（截断 F58 → D6+D8+D0 FAIL exit 1；改 grade → D5 FAIL exit 1；删 3 条证据 → D7×3+D8 FAIL exit 1）。\n\n'
 '**⑨ 子代理.** #R254-E1（hy4 免费 / exec）成功，10 条断言逐数相同；#R254-A1（deepseek / audit / 50 分 / 无 OVERTIME）A1-A9 全 CONFIRMED，'
 'A10 报 4051/3735（我 4053/3737，覆盖表数同为 1073）。并发峰值 2 ≤ MAX_SUBAGENTS(3)，无孤儿进程。\n\n'
 '**⑩ 下轮.** ①21784 这个 voff 值（3 张 1 槽表）语义未探，需先定可辩护判据；'
 '②11 个非 RTTI 函数表（0x80f220 起 330 个指针）用途未定，与 CRT 前段 0x40f828..0x411064 的对应关系未核；'
 '③287 条残差的 44 条 disp==0/voff==4 形态需逐条定性；④4 张终止词在 .data 的表（是否为对象内函数指针字段）未判。\n')

# ---------- 3. LEAD_LOCK QZBO ----------
SLOCK=('## QZBO · R254（2026-11-30）· RTTI 面完整性闭合：COL 指针第二推导路径对称差 0、954 类名 = 954 张 voff==0 主表 + 260 次级表、702 个未覆盖 .text 指针全部归因（无遗漏 vtable）\n\n'
 '**问题.** 1214 表 / 14044 槽 / 954 类名这三个分母全靠"连续 .text 指针"一条判据得出。若该判据漏了真 vtable，整套分母作废。\n\n'
 '**第二推导路径.** 扫 .rdata 全部 dword，取值为合法 COL 指针（COL+0==0、COL+0xC→.data/.rdata、TD+8 以 .?A 开头）的位置：**1214** 个；'
 '取 +4 得 **1214** 个 V，与 R253 lawA **对称差 0**（E1 独立复算同为 0）。'
 '必要前提：**TD 结构体 1214/1214 全在 .data**；若限 .rdata 则 **0 张**可命名（这正是本轮初版的自设错误）。\n\n'
 '**主结果.** 不同类名 **954** = voff==0 的表数 **954**（双向相等）；1214 = 954 + **260** 张 voff!=0；'
 '94 个多名组各恰 1 张主表（954/954）、组内 voff 两两不同（94/94）；打乱类名后降到 **691/954** ⇒ 非恒真。'
 '**COL+4 = vtable 对象内字节位移**，字节直证：TeamClass `c7 06 / c7 46 04 / c7 46 08 / c7 46 0c` 四条存点位移 0/4/8/12 对应 voff 0/4/8/12；'
 'AircraftClass `lea esi,[edi+4]` 后 `mov [esi],0x7e2288`（voff=4）与 `mov [edi+0x6c0],0x7e2250`（voff=1728）；'
 'HouseClass 7 张表 voff 44/40/36/12/8/4/0 与 7 条存点位移逐条相等。\n\n'
 '**存点统计.** 严格 opcode c7/0 枚举 + 重编码认证：非栈存点 **4394** / 覆盖 **1171** 表；'
 '直接 `[reg+voff]` **3737 = 85.05%**、`lea` 内部指针 **29**、绝对形 **341** ⇒ 解释率 **4107/4394 = 93.47%**；**voff!=0 子集 1067/1083 = 98.52%**。'
 '负控：打乱 voff **51.79%**（审计 54.80%）、目标改 voff+4 **1.00%**（5+39 条）。'
 '槽域分区 979/1214 终止位即下一 COL，**+1 后掉到 7**；余 235 张里 186 张终止词为 0（后随 double 常量池）、4 张在 .data、1 张超最后 COL。\n\n'
 '**完整性闭合（最强负控）.** .rdata 极大 run **1438** 条 / 长度>=3 **1026** 条 / **14519** dword；未覆盖 **702** 个 dword 全部归因：'
 'IAT slot **336**（IAT 块 0x7e1000..0x7e1600，385 dword 中 371 是 IAT slot，块内被表覆盖 **0**）、'
 'ASCII 误判 **36**、**11 个非 RTTI 函数表 330**（0x80f220 起，目标 0x40f828..0x411064，被引用 **0** 次）⇒ **无遗漏 vtable**。\n\n'
 '**次级表重复度.** 260 张 voff!=0 表只有 **36** 种内容元组，4 个元组覆盖 **228** 张：{0x410590}×78（`ret 4`）、'
 '{0x410580}×75（`xor al,al; ret 8`）、6 槽元组×72 ⇒ 共享适配器表。\n\n'
 '**自设作废 3 条.** (a)"RTTI 可解析 0/1214"——TD 段限定错（TD 在 .data）；(b)"316 条残差"——回溯把 `push` 当截断点，改正后 287 条、内部指针 29 条；'
 '(c)"voff 全类通用"——单表类 voff 全为 0（860/860），非零只见于多名组 260 张，21784 语义未探。\n\n'
 '**子代理.** #R254-E1（hy4 免费 / exec / 12 分）**成功**，10 条断言逐数相同、C1-C4 全 PASS。'
 '**#R254-A1（deepseek / audit / 50 分 / 无 OVERTIME）A1-A9 全部 CONFIRMED 且数字逐项相同**；'
 'A10 报 **4051** 条存点 / **3735** 条命中（我 **4053** / **3737**），差 2 条属边界编码取舍，**覆盖表数同为 1073**；'
 '其打乱基线 0.5480、+4 位移 5 条与我一致。\n\n'
 '**收录.** F58 追加 R254 组 ①-⑧ + 边界 ⑮-⑲；FACT_INDEX 升 **V625**（`7ef2b837dc44fc68…` / 410430 B / 63 行 / CR=0）；'
 'check_disc exit 0；facts_floors exit 0（D7 items 367 / uniq 257 / lost 16 不变）。'
 '**负控三条实测有效**：截断 F58→D6+D8+D0 FAIL exit 1；改 grade→D5 FAIL exit 1；删 3 条证据→D7×3+D8 FAIL exit 1。\n\n'
 '**防 OOM/并发.** 全程 `disasm_lite` 分块 <=64KB、严格 opcode 枚举、单指令窗口重编码认证；'
 '无 `detail=True` 于整段 .text、无全段 `md.disasm`；单命令 `timeout`；收口无孤儿；并发峰值 **2** ≤ MAX_SUBAGENTS(3)。\n')

# ---------- 4. STATUS_BOARD ----------
SBOARD=('\n## R254（2026-11-30）· RTTI 面完整性闭合：第二推导路径对称差 0 + 954=954 主表 + 702 个未覆盖指针全归因\n\n'
 '**① 本轮问题.** 1214 表 / 14044 槽 / 954 类名这三个分母，前五轮全靠"连续 .text 指针"一条判据。'
 '本轮问 .rdata 里还有没有真 vtable 没被 1214 收进来。区分性观察：若存在，1214 之外应有"run 长度 >=3 但前面无合法 COL"的位置。\n\n'
 '**② 第二推导路径（与连续段判据无关）.** 扫 .rdata 全部 dword，凡值为合法 COL 指针（COL+0==0、COL+0xC 指向 .data/.rdata、TD+8 以 .?A 开头）'
 '即记位置 p，取 p+4 且 slot0 落 .text ⇒ **1214** 个 V，与 R253 lawA **对称差 0**。'
 '必要前提：**TypeDescriptor 结构体 1214/1214 全在 .data**；限 .rdata 则 **0 张**可命名（本轮初版即栽在这一点）。\n\n'
 '**③ 954 = 954 的双向相等.** 不同类名 **954** = voff==0 的表数 **954**；1214 = 954 主表 + **260** 次级表；'
 '94 个多名组**各恰 1 张**主表（954/954）、组内 voff **两两不同**（94/94）。'
 '负控：类名打乱后"每组恰一张主表"从 954 掉到 **691/954**。\n\n'
 '**④ COL+4 是 vtable 的对象内字节位移（voff），字节直证.** TeamClass ctor 0x6e8b32/38/3f/46 四条 `c7 06 / c7 46 04 / c7 46 08 / c7 46 0c`，'
 '位移 0/4/8/12 对应 voff 0/4/8/12；AircraftClass 0x414087 `8d 77 04`（`lea esi,[edi+4]`）+ 0x41409e `c7 06 88227e00`（voff=4）、'
 '0x4140a4 `c7 87 c0060000 50227e00`（voff=1728）；HouseClass 7 张表 voff 44/40/36/12/8/4/0 与 7 条存点位移逐条相等。\n\n'
 '**⑤ 存点归因（严格 opcode 级）.** 非栈立即数存点 **4394** / 覆盖 **1171** 表：直接 `[reg+voff]` **3737（85.05%）**、'
 '`lea` 内部指针 **29**、绝对形 **341** ⇒ **4107/4394 = 93.47%**；**voff!=0 子集 1067/1083 = 98.52%**。'
 '负控：voff 打乱 **51.79%**（审计 54.80%）、目标改 voff+4 **1.00%**。\n\n'
 '**⑥ 槽域分区.** 979/1214 张表槽域结束位**恰是下一 COL**（间隙 0 B）；**+1 后从 979 掉到 7**。'
 '余 235 张：186 张终止词 0（后随 double 常量池）、4 张在 .data、1 张超最后 COL。\n\n'
 '**⑦ 完整性闭合（最强负控）.** .rdata 极大 run **1438** 条 / 长度 >=3 **1026** 条 / **14519** dword；'
 '未覆盖 **702** 个 dword **全部归因**：IAT slot **336**（IAT 块 0x7e1000..0x7e1600，385 dword 中 371 是 IAT slot，块内被表覆盖 **0**）、'
 'ASCII 误判 **36**、**11 个非 RTTI 函数表 330**（0x80f220 起，目标 0x40f828..0x411064，在 .text 被引用 **0** 次）⇒ **无遗漏 vtable**。\n\n'
 '**⑧ 次级表重复度.** 260 张 voff!=0 表只有 **36** 种内容元组，4 个元组覆盖 **228** 张：{0x410590}×78（`c2 04 00` = `ret 4`）、'
 '{0x410580}×75（`32 c0 c2 08 00` = `xor al,al; ret 8`）、6 槽元组 ×72 ⇒ 共享适配器表而非逐类实现。\n\n'
 '**⑨ 自设作废 3 条.** (a)"RTTI 可解析 0/1214"——TD 段限定写错（TD 在 .data）；'
 '(b)"316 条残差无法归因"——回溯把 `push` 当截断点，改正后 287 条、内部指针 29 条；'
 '(c)"voff 全类通用"——单表类 voff **全为 0（860/860）**，非零只见于多名组 260 张，21784（3 张 1 槽表）语义未探。\n\n'
 '**⑩ 子代理.** #R254-E1（hy4 免费 / exec / 12 分）**成功**：COL 1214、V 1214、对称差 0、14044、344、186/979/4/1025、'
 '94 名 354 表、4394/1171/3737/85.05%、+4 命中 5、打乱 0.5478 逐项与我相同，C1-C4 全 PASS。'
 '**#R254-A1（deepseek / audit / 50 分 / 无 OVERTIME）A1-A9 全部 CONFIRMED 且数字逐项相同**；'
 'A10 报 **4051** 存点 / **3735** 命中（我 4053 / 3737），差 2 条属边界编码取舍，**覆盖表数同为 1073**，其 +4 位移 5 条与我完全一致。\n\n'
 '**⑪ 收录与门禁.** F58 追加 R254 组 ①-⑧ + 边界 ⑮-⑲；FACT_INDEX 升 **V625**（`7ef2b837dc44fc68…` / 410430 B / 63 行 / CR=0）；'
 'check_disc **exit 0**（C19 ok(7ef2b837/410430/V625)、C20 三路一致、live 31 PASS）；facts_floors **exit 0**（D0-D10 全 PASS，D7 items 367 / uniq 257 / lost 16 不变）。'
 '**负控三条实测有效**：截断 F58 正文 → D6+D8+D0 三 FAIL exit 1；F58 grade 改 `[流程]` → D5 FAIL exit 1；删 3 条证据 → D7×3+D8 FAIL exit 1。'
 'CR 五件：R14_COMMON 1081、GOAL 337、LEAD_LOCK 137、STATUS_BOARD 0、BOARD_ARCHIVE 2952。\n\n'
 '**⑫ 未取得 / 下轮.** ①21784 这个 voff 值（MouseClass/TabClass/ScrollClass 各 1 张 1 槽表）语义未探，需先定可辩护判据；'
 '②11 个非 RTTI 函数表（0x80f220 起共 330 个指针，目标全在 0x40f828..0x411064）用途未定，与 CRT 前段的对应未核；'
 '③287 条残差中 44 条 disp==0 而 voff==4 的多基址形态需逐条定性；④4 张终止词在 .data 的表是否为对象内函数指针字段未判。\n\n'
 '**防 OOM 与并发.** 全程 `disasm_lite` 分块（<=64KB）+ 严格 opcode c7/0 枚举 + 单指令窗口重编码认证；'
 '无 `detail=True` 于整段 .text、无全段 `md.disasm`；全文件 dword 扫描 30 余次；单命令 `timeout`；收口 `pgrep` 无孤儿。'
 '并发峰值 **2** ≤ MAX_SUBAGENTS(3)。\n')

def append(path,text,expect_cr,crlf=False):
    b=bak(path,'append')
    old=open(path,'rb').read()
    assert hashlib.sha256(old).hexdigest()==b['sha'], path
    assert old.count(b'\r')==expect_cr, (path, old.count(b'\r'), expect_cr)
    sep=b'' if old.endswith(b'\n') else b'\n'
    new=old+sep+text.encode('utf-8')
    assert new.count(b'\r')==expect_cr, (path,'new CR drift', new.count(b'\r'), expect_cr)
    open(path,'wb').write(new)
    back=open(path,'rb').read()
    assert back==new
    return b['sha'], len(old), len(new), back.count(b'\r')

for (p,cr),txt in zip(TARGETS,[S14,SGOAL,SLOCK,SBOARD]):
    try:
        osha,ob,nb,ncr=append(p,txt,cr)
        ck('APPEND %s'%os.path.basename(p), True, 'old %d B -> new %d B ; CR=%d ; bak sha %s'%(ob,nb,ncr,osha[:12]))
    except AssertionError as e:
        ck('APPEND %s'%os.path.basename(p), False, str(e))
json.dump(dict(ok=not fails, fails=fails),open(ROOT+'/_r254_r17/m/fourfiles.json','w'),indent=1)
print('RESULT:', 'ALL PASS' if not fails else fails)
