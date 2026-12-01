# -*- coding: utf-8 -*-
"""R276: 升 FACT_INDEX V637 -> V638，在 F58 列 2 追加 R276 证据组、列 4 追加 limitations
（含对 R275「954/954」与「254 组 0 违例」两条的降级/修正说明）。第 4 列同时追加限制行。"""
import csv, io, hashlib, os, sys

src = 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V637/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


ck('F0 V637 sha', hashlib.sha256(raw).hexdigest() ==
   '36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c',
   hashlib.sha256(raw).hexdigest()[:16])
ck('F0b CR=0', raw.count(b'\r') == 0)
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F0c 63 行 5 列', len(rows) == 63 and all(len(r) == 5 for r in rows),
   (len(rows), {len(r) for r in rows}))
ADD = (
    "【R276 追加·.detour 描述符全解 + COL+4 = RTTI mdisp + 装表位移律修正表】"
    "(1) **.detour 描述符 16 dword 全解**（文件偏移 0x497000 直读；主会话自测）：0x40 / 0x727444 / 0x25c0 / 0x25c0 / "
    "0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0。"
    "**[+0x10]/[+0x14] = 0x40f0e0/0x140 是 RVA + 长度**，目标 VA 0x80f0e0（.rdata、fileoff 0x40f0e0、raw 可读），"
    "0x140 = 16 x 20 = 完整 IMAGE_IMPORT_DESCRIPTOR 数组：15 条命名记录（KERNEL32 / USER32 / GDI32 / ADVAPI32 / SHELL32 / ole32 / "
    "OLEAUT32 / WINMM / WSOCK32 / DDRAW / DSOUND / VERSION / COMCTL32 / IMM32 / binkw32，FirstThunk 依次 0x3e10d0 / 0x3e1394 / "
    "0x3e1058 / 0x3e1000 / 0x3e138c / 0x3e15c8 / 0x3e135c / 0x3e1528 / 0x3e1540 / 0x3e1048 / 0x3e1050 / 0x3e1518 / 0x3e1028 / "
    "0x3e10b4 / 0x3e1590）+ 一条全零终止项，与 pefile 活动导入表**按 DLL 名对齐后 FirstThunk 15/15 相等**，活动表多出的正是 xyr.dll "
    "⇒ 这是**注入器带来的原始导入描述符表副本**，不是补丁源也不是校验和来源。"
    "**[+0x20]/[+0x24] = 0x3e1000/0x608 与 PE DD[12] IMAGE_DIRECTORY_ENTRY_IAT 的 RVA/Size 逐位相等**；0x608 = 386 dword，按 RVA 解读 "
    "**339 条是 Hint/Name RVA**（逐条读出 2 字节 hint + 函数名如 RegQueryInfoKeyA，339/339 通过）、32 条 ordinal 高位、15 条 0（各 DLL 的 IAT 结束槽）⇒ **宿主 IAT**。"
    "**[+0x08] = [+0x0c] = 0x25c0** 是 .detour 内**新导入描述符表**偏移（DD[1] RVA 0x7955c0 − .detour RVA 0x793000 = 0x25c0；DD[1] Size 0x154 = 17 x 20），"
    "该处 16 条记录读出的 DLL 名比原表**多一条 xyr.dll**，且 0x25c0 + 0x154 + 4 = 0x2718 = .detour vsize，**恰好到节尾**。"
    "**[+0x28] = 0x793000** 为 .detour 自身 RVA；**[+0x2c] = 0x108** 为**嵌套于 .detour+0x40 的 MZ 头**（fileoff 0x497040）的 e_lfanew（**订正 R275 的「存根自身 DOS 头」措辞**：段首首 dword 0x40、段首+0x3c 为 0，段首不是 DOS 头）；**[+0x00] = 0x40** 是该 MZ 相对描述符起点的偏移。"
    "**[+0x04] = 0x727444 仍未定性**：整镜像小端仅 1 次（自身）、大于文件 0x49a110、按 VA 落 .text 中段指令流且 VA%16=4、按 RVA 落 .data **零填充尾**（.data RVA 0x412000..0x779be4，raw 只到 0x47e000）、"
    "不是 crc32/adler32/sum/xor 对整文件 / 前 0x497000 / .text / .rdata / .data / IAT 块 / 描述符块任一取值、不等于任何节字段或其和差（最近者 .rsrc.rva 差 0x52bbc）；唯一相容解释是「把 0x2718 字节载荷拷进 .data 零填充尾的目标 RVA」（0x727444 + 0x2718 = 0x729b5c < 0x779be4）但载荷内无任何 dword 指向该区间，只记候选。"
    "(2) **载荷 372 条自相对 dword 分解（R275 遗留⑤闭合）**：取值落在 [0x793000, 0x795718) 的 dword 共 373 条，减 .detour+0x28 自基址 = **372** = "
    "**339 条宿主 IAT 的 RVA 值型 ILT 槽**（新描述符表 OriginalFirstThunk 数组逐元素；逐 DLL 全命中 KERNEL32 162 / USER32 96 / GDI32 22 / ADVAPI32 9 / SHELL32 1 / ole32 15 / WINMM 5 / DDRAW 1 / VERSION 3 / IMM32 6 / binkw32 13）+ "
    "**33 条新描述符表自身字段**（每记录 OFT/Name/FT 落 .detour 内者），339 + 33 = 372 **无剩余**。反控：以 ImageBase 为基扫描 0 命中、.text RVA 0x1000 为基 7 条全在描述符区非指针。⇒ 不是「一张表」，是**新导入表三类引用的并集**。"
    "(3) **COL+4 = MSVC RTTI 的 mdisp（子对象偏移）**：COL = (dword[0]=0 签名槽, dword[4]=**mdisp**, dword[8]=0, dword[0xc]=td, dword[0x10]=CHD)；"
    "CHD = (dword[4]=attr ∈ {0,1,5}, dword[8]=n, dword[0xc]=BCD 数组)；BCD 20 字节 = (td, numContainedBases, **mdisp**, pdisp, vdisp)。"
    "5302 条 BCD 实测：**vdisp 全 0、pdisp 全 0xffffffff**、mdisp 非零 1498 条（4/8/12/24/36/40/44/172/240/248/1728/21784，全 4 的倍数）；CHD 共 955 个、1216 个 COL 引用、261 次共享引用。"
    "COL+4 落在**自己 CHD 的 mdisp 集合**里 **1214/1216**（不落 2 条 = bad_cast / _com_error，其 CHD 基类数为 0、偏移字段放自指针）；反控 COL+4 整体 +4 命中降到 158/262、对随机另一 CHD 的 mdisp 集合命中 74/262 ⇒ 判据有区分力。"
    "**954 条 COL+4 == 0 为主视图**（其 CHD 中 mdisp=0 的 BCD 带本类 td，954/954）；**260 条 COL+4 != 0 为接口次视图**，按 RTTI 归属 INoticeSink 81 / INoticeSource 78 / IRTTITypeInfo 78 / ILocomotion 12 / IPiggyback 6 / IFlyControl 1 / ILinkStream 1 / IConnectionPointContainer 1 / IPublicHouse 1 / IHouse 1；"
    "**独立第二证据线（不依赖 RTTI 名字）：这 260 张次视图 vtable 的虚函数个数按接口恒定** —— INoticeSink 全 1、INoticeSource 全 1、IRTTITypeInfo 全 6、ILocomotion 全 50、IPiggyback 全 8、IFlyControl 9、ILinkStream 5、IConnectionPointContainer 5、IPublicHouse 9、IHouse 15，**260/260 无例外**。"
    "每个 CHD 的偏移集合是其 mdisp 集合的子集 **954/955**，每个 CHD 恰有 1 个 offset-0 COL（954 个 CHD 成立）。"
    "**逐字节案例 AircraftClass**（5 视图 1728/12/8/4/0，CHD 0x7fb4b0 n=18）：0x413d87 [esi+0]←0x7e22a4(0) / 0x413d8d [ebp+0]←0x7e2288(4，ebp 前有 lea) / 0x413d94 [esi+8]←0x7e2280(8) / 0x413d9b [esi+12]←0x7e2278(12) / 0x413da2 [esi+1728]←0x7e2250(1728)；"
    "另两处构造 0x41408a..0x4140a4 与 0x41b4e1..0x41b4fb 同样五条逐个对齐；五张视图虚函数数 **341 / 9 / 1 / 1 / 6**（offset 0 是主 vtable）。"
    "(4) **装表位移律修正（自抓测量缺陷，订正 R275 的两个数字）**：R275 的 store 解析正则只接受十六进制位移（dword ptr [reg + 0x..]），而 capstone 对 **< 0xa 的位移打印十进制**（dword ptr [eax + 4]），"
    "于是所有位移 0..9 的装表站点被静默丢弃 **773** 条（只可能是 4 有 383、8 有 390）；修正后 mov-imm 装表 **4951 → 5724**，esp 基址 1112 → 1188。"
    "修正后的律（根寄存器 key：把 lea/mov/add/sub 追到根寄存器并累加增量；EQUAL = 每站点 disp+bias == COL+4，CONSIST = 组内 delta 一致）："
    "multi-COL + root-reg **284 组 EQUAL 284 / 违例 0**（CONSIST 284/0）；multi-COL + raw-reg 209 / 208 / 1；single-COL + root-reg **529 组 EQUAL 391 / 违例 138**（CONSIST 437/92）；single-COL + raw-reg 539 / 384 / 155。"
    "旧（丢弃十进制位移的）解析：multi-COL root-reg **252 组 EQUAL 252 / 违例 0**、single-COL root-reg **526 / 391 / 135** ⇒ **R275 发表的「254 组 0 违例」落在旧解析的 CONSIST 口径上，可复现但偏低 32 组**。"
    "单 COL 域 138 组违例的语义：单视图类（COL+4 恒 0）的同一张 vtable 被装进非 0 位移，字节上分不出「模板类作为成员内嵌」与「装进另一对象的子对象」；证据是 **121/138（87.7%）的类名是模板容器**（?$DynamicVectorClass@ / ?$VectorClass@ / ?$TypeList@ / ?$List@ / ?$VectorClass@V?$TPoint3D@H@@ 等），典型位移 32/36/56/1644/1668/6020；「该函数内另有主视图装表」这一判别式**实测不具区分力**（违例 71/119 有、满足组 90/404 有），故不采纳。"
    "⇒ **单 COL 家族上 EQUAL 不成立不是律错，而是域不适配**：律的适用域是「多视图类」，单视图类无法用它验证。"
    "(5) **symbols.json 的 col_va 语义降级（订正 R275 的 954/954）**：symbols 的 954 个 vtable_va **全部**在 census 1214 张里（子集成立），但与「主视图 954 张」既不相等也不互含：**|S − 主视图| = 12、|主视图 − S| = 12**；"
    "12 条落在次视图上的记录全部是 Locomotion 家族（Drive / DropPod / Fly / Hover / Locomotion / Jumpjet / Mech / Rocket / Ship / Teleport / Tunnel / Walk），其 col_va 取 CHD 里 offset 为 4 或 24 的次视图；对应缺失的 12 张主视图 vtable 为 0x7e7f7c / 0x7e8344 / 0x7e8ac0 / 0x7eadc8 / 0x7eaec0 / 0x7ece34 / 0x7edc38 / 0x7f0be8 / 0x7f2e58 / 0x7f50cc / 0x7f5af0 / 0x7f6ac4。"
    "该 12 条与 R275 说的「88 条 col_va != dword[vt-4]」**不是同一集合**（88 条的 dword[vt-4] 偏移分布 {0:82, 4:6}）。**col_va 精确语义：860 条是其 CHD 里唯一的 offset-0 COL（真主视图 COL）、94 条指向非零偏移视图**（12:76、24:6、1728:1、21784:3、4:1、44:1）⇒ R275 的「col_va 恒等于家族最小地址主视图 COL，954/954」成立的是 **860/954**；「家族地址最小的 COL」在此处不等价于「主视图 COL」。"
    "后续凡把 col_va 当该 vtable 的 COL 用，须先在 94 类上改读 dword[vt-4]。"
)
LIM = (" R276 追加：①0x727444 仍未定性（「载荷拷进 .data 零填充尾的目标 RVA」是唯一相容解释，但载荷内零 dword 引用它，需 xyr.dll / xwis.dll 侧读码或动态取证才能定案）；"
       "②单 COL 域的 138 组 EQUAL 违例缺「内嵌成员 vs 其它对象子对象」的判别式（「同函数内另有主视图装表」已实测不具区分力 71/119 vs 90/404）；"
       "③260 张次视图 vtable 的 COL 归属已由 RTTI mdisp + 接口 vfunction 计数双线闭合，但它们的**构造器装表站点**只对 AircraftClass 给出了 3 处样例，尚未逐一清点；"
       "④symbols.json 的 94 条非主视图 col_va 属生成侧取法（source 字段指向的生成器口径），不是二进制事实，未在 binary 侧修正；"
       "⑤R275 的三处数字已被本轮订正：「254 组 0 违例」应为旧解析 CONSIST 口径且修正后为 284 组 0 违例（EQUAL）、「954/954 主视图」应为 860/954、「.detour 存根自身 DOS 头」应为嵌套于 .detour+0x40 的 MZ 头；"
       "⑥审计 #926（deepseek/audit，50 轮配额内交付）对 C1/C2/C3/C4/C5 五条给成立/部分成立，主会话逐条复算一致，其中 C2（须按 DLL 名对齐）与 C4（0x108 属嵌套 MZ）两处降级已写入本组。")
out = []
for r in rows:
    if r[0] == 'F58':
        r = r[:]
        r[1] = r[1] + ADD
        r[4] = r[4] + LIM
    out.append(r)
buf = io.StringIO()
w = csv.writer(buf, delimiter='\t', quoting=csv.QUOTE_MINIMAL, lineterminator='\n')
for r in out:
    w.writerow(r)
newb = buf.getvalue().encode('utf-8')
ck('F1 CR=0', newb.count(b'\r') == 0)
ck('F2 字节数增加', len(newb) > len(raw), (len(raw), len(newb)))
d = 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V638'
os.makedirs(d, exist_ok=True)
tgt = d + '/FACT_INDEX.tsv'
ck('F3 目标不存在（独占）', not os.path.exists(tgt))
with open(tgt, 'xb') as f:
    f.write(newb)
chk = open(tgt, 'rb').read()
rows2 = list(csv.reader(io.StringIO(chk.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
ck('F4 回读 63 行 5 列', len(rows2) == 63 and all(len(r) == 5 for r in rows2))
ck('F5 除 F58 外逐单元格不变',
   all(rows[i] == rows2[i] for i in range(63) if rows[i][0] != 'F58'))
ck('F6 F58 列 3/5 不变', rows2[[r[0] for r in rows2].index('F58')][2] ==
   rows[[r[0] for r in rows].index('F58')][2] and
   rows2[[r[0] for r in rows2].index('F58')][3] ==
   rows[[r[0] for r in rows].index('F58')][3])
print('[OK] V638 %d bytes sha %s' % (len(chk), hashlib.sha256(chk).hexdigest()))
if fails:
    sys.exit(1)
