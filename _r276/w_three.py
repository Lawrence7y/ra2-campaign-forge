# -*- coding: utf-8 -*-
"""R276 四件套写入器：R14_COMMON §2.320 / LEDGER §1373 / LEAD_LOCK RM / BOARD R276。
每步：wx 独占备份 -> 断言旧 sha/CR/结构 -> 一次性写 -> 回读校验。
"""
import os, re, hashlib, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


def bak(path, tag):
    b = open(path, 'rb').read()
    dst = '%s/%s.before_r276_%s_%s.bak' % (BASE, os.path.basename(path), tag,
                                           time.strftime('%Y%m%d_%H%M%S'))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return b, dst


# ---------------- R14_COMMON §2.320 ----------------
RC = TIER + '/R14_COMMON.md'
old, dst = bak(RC, 'RC')
ck('R0 R14 CR=1081', old.count(b'\r') == 1081, old.count(b'\r'))
txt = old.decode('utf-8')
secs = re.findall(r'^## (2\.\d+)', txt, re.M)
ck('R1 307 节且末节 2.319', len(secs) == 307 and secs[-1] == '2.319', (len(secs), secs[-1]))
SEC = """
## 2.320 · R276 .detour 描述符全解（导入描述符数组 / IAT / 新导入表 / 372 条自相对 dword 分解）+ COL+4 = RTTI mdisp（主视图 954 / 次视图 260）+ 装表位移律修正表 + symbols.json col_va 语义降级（860/954）

**开局问题.** R275 遗留两项：单 COL 家族的装表位移语义未给；.detour 描述符 [0x10]/[0x14] 与 [0x20]/[0x24] 两块宿主区间语义未定。判别观察：若这两对字段是 RVA，则 0x40f0e0 必须落在某段 raw-backed 区且 0x140 能整除出定长记录、0x3e1000/0x608 必须与 PE 可选头数据目录某项逐位相等；VA 或文件偏移口径下则不成立。

**A · 描述符 16 dword 全解.** 0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0。①[+0x10]/[+0x14] = 0x40f0e0/0x140 是 **RVA + 长度**，目标 VA 0x80f0e0（.rdata，fileoff 0x40f0e0，raw 可读），0x140 = 16 x 20，该处是完整 **IMAGE_IMPORT_DESCRIPTOR 数组**：15 条命名记录（KERNEL32/USER32/GDI32/ADVAPI32/SHELL32/ole32/OLEAUT32/WINMM/WSOCK32/DDRAW/DSOUND/VERSION/COMCTL32/IMM32/binkw32，FirstThunk 依次 0x3e10d0/0x3e1394/0x3e1058/0x3e1000/0x3e138c/0x3e15c8/0x3e135c/0x3e1528/0x3e1540/0x3e1048/0x3e1050/0x3e1518/0x3e1028/0x3e10b4/0x3e1590）+ 一条全零终止项；与 pefile 活动导入表**按 DLL 名对齐后 FirstThunk 15/15 相等**，活动表多出的正是 xyr.dll。⇒ 这不是补丁源也不是校验和来源，是**注入器带进来的原始导入描述符表副本**。②[+0x20]/[+0x24] = 0x3e1000/0x608 与 PE **DD[12] IMAGE_DIRECTORY_ENTRY_IAT 的 RVA/Size 逐位相等**；0x608 = 386 dword，按 RVA 解读 339 条是 Hint/Name RVA（逐条读出 2 字节 hint + 如 RegQueryInfoKeyA 的函数名，339/339 通过）、32 条 ordinal 高位标记、15 条 0（各 DLL 的 IAT 结束槽）⇒ 就是**宿主 IAT**。③[+0x08] = [+0x0c] = 0x25c0 = .detour 内**新导入描述符表**偏移（DD[1] RVA 0x7955c0 − .detour RVA 0x793000 = 0x25c0，DD[1] Size 0x154 = 17 x 20），16 条记录读出的 DLL 名比原表**多一条 xyr.dll**，且 0x25c0 + 0x154 + 4 = 0x2718 = .detour vsize，**恰好到节尾**。④[+0x28]=0x793000 为 .detour 自身 RVA；[+0x2c]=0x108 为**嵌套于 .detour+0x40 的 MZ 头**（fileoff 0x497040）的 e_lfanew（R275 写"存根自身 DOS 头"措辞不准，段首不是 DOS 头：首 dword 0x40、段首+0x3c 为 0）；[+0x00]=0x40 是该 MZ 相对描述符起点的偏移。⑤[+0x04]=0x727444 **仍未定性**：整镜像小端 1 次（即自身）、不是文件大小（> 0x49a110）、按 VA 落在 .text 中段指令流且 VA%16=4、按 RVA 落在 .data **零填充尾**（.data RVA 0x412000..0x779be4，raw 只到 0x47e000）、不是 crc32/adler32/sum/xor 对整文件/前 0x497000/.text/.rdata/.data/IAT/描述符块的任一值、不等于任何节字段或其和差（最近者 .rsrc.rva 差 0x52bbc）；唯一相容解释是"把 0x2718 字节载荷拷进 .data 零填充尾的目标 RVA"（0x727444 + 0x2718 = 0x729b5c < 0x779be4），但载荷内无任何 dword 指向该区间，只能记候选。

**B · 载荷 372 条自相对 dword 分解（R275 遗留⑤闭合）.** 取值落在 [0x793000, 0x795718) 的 dword 共 373 条，减 .detour+0x28 的自基址 = **372**，分解为：**339** 条 = 宿主 IAT 里 RVA 值型 **ILT 槽**（新描述符表 OriginalFirstThunk 数组逐元素；逐 DLL 全命中 KERNEL32 162 / USER32 96 / GDI32 22 / ADVAPI32 9 / SHELL32 1 / ole32 15 / WINMM 5 / DDRAW 1 / VERSION 3 / IMM32 6 / binkw32 13）+ **33** 条 = 新描述符表自身字段（每记录 OFT/Name/FT 里落 .detour 内者），与 ILT 的 33 条 ordinal 型槽数量相等但位置无关；**339 + 33 = 372，无剩余**。反控：以 ImageBase 为基扫描 0 命中；以 .text RVA 0x1000 为基 7 条（全在描述符区，非指针）。⇒ 这不是"一张表"，是**新导入表三类引用的并集**。

**C · COL+4 = MSVC RTTI 的 mdisp（子对象偏移）.** COL 布局：dword[0]=0 签名槽、dword[4]=**mdisp**、dword[8]=0、dword[0xc]=type_descriptor、dword[0x10]=CHD；CHD = dword[4]=attr（0/1/5）、dword[8]=基类数 n、dword[0xc]=基类描述符数组；BCD 20 字节 = (td, numContainedBases, **mdisp**, pdisp, vdisp)。实测 5302 条 BCD：**vdisp 全 0、pdisp 全 0xffffffff**、mdisp 非零 1498 条（4/8/12/24/36/40/44/172/240/248/1728/21784…，全为 4 的倍数）；CHD 共 955 个，1216 个 COL 引用之，261 次共享引用。COL+4 落在**自己 CHD 的 mdisp 集合**里 **1214/1216**（不落 2 条 = bad_cast / _com_error，其 CHD 基类数为 0、偏移字段放自指针）；COL+4 整体 +4 后命中降到 158/262、对随机另一 CHD 的 mdisp 集合命中 74/262 ⇒ 判据有区分力。其中 **954 条 COL+4 == 0** 且其 CHD 里 mdisp=0 的那条 BCD 带的 td 正是本 COL 的 td（954/954）⇒ **主视图**；剩下 **260 条 COL+4 != 0**，其 CHD 在该 mdisp 处的 BCD 带的是**另一个类**的 td，按归属：INoticeSink 81 / INoticeSource 78 / IRTTITypeInfo 78 / ILocomotion 12 / IPiggyback 6 / IFlyControl 1 / ILinkStream 1 / IConnectionPointContainer 1 / IPublicHouse 1 / IHouse 1 ⇒ **接口子对象次视图**。独立第二条证据线（不依赖 RTTI 名字）：这 260 张次视图的虚函数个数按归属接口分桶后**每个接口一个定值**——INoticeSink 全 1、INoticeSource 全 1、IRTTITypeInfo 全 6、ILocomotion 全 50、IPiggyback 全 8、IFlyControl 9、ILinkStream 5、IConnectionPointContainer 5、IPublicHouse 9、IHouse 15，**260/260 无例外**。每个 CHD 的偏移集合是 CHD mdisp 集合的子集 954/955，且每个 CHD 恰有 1 个 offset-0 COL（954 个 CHD 成立）。逐字节案例 AircraftClass（5 视图 1728/12/8/4/0）：0x413d87 [esi+0]←0x7e22a4(0) / 0x413d8d [ebp+0]←0x7e2288(4，ebp 前有 lea) / 0x413d94 [esi+8]←0x7e2280(8) / 0x413d9b [esi+12]←0x7e2278(12) / 0x413da2 [esi+1728]←0x7e2250(1728)；另两处构造 0x41408a..0x4140a4 与 0x41b4e1..0x41b4fb 同样五条逐个对齐；五张视图虚函数数 **341 / 9 / 1 / 1 / 6**（offset 0 是主 vtable）。

**D · 装表位移律修正表（含一轮自抓测量缺陷）.** 缺陷：R275 的 store 正则只接受十六进制位移（"dword ptr [reg + 0x..]"），而 capstone 对 **< 0xa 的位移打印十进制**（"dword ptr [eax + 4]"），于是位移 0..9 的装表站点被静默丢弃 **773** 条（只可能是 4 有 383、8 有 390）；修正后 mov-imm 装表 **4951 → 5724**，esp 基址 1112 → 1188。修正后的律（根寄存器 key 追 lea/mov/add/sub 累加增量；EQUAL = 每站点 disp+bias == COL+4，CONSIST = 组内 delta 一致）：multi-COL + root-reg **284 组 EQUAL 284 / 违例 0**、CONSIST 284/0；multi-COL + raw-reg 209 / 208 / 1；single-COL + root-reg **529 组 EQUAL 391 / 违例 138**、CONSIST 437/92；single-COL + raw-reg 539 / 384 / 155。旧（丢弃十进制位移的）解析：multi-COL root-reg 252 组 EQUAL 252 / 0，single-COL root-reg 526 / 391 / 135 ⇒ R275 的"254 组 0 违例"落在旧解析的 CONSIST 口径上，可复现但偏低 32 组。单 COL 域的 138 组违例语义：单视图类（COL+4 恒 0）的同一张 vtable 被装进非 0 位移，字节上分不出"模板类作为成员内嵌"与"装进另一对象的子对象"；证据是 **121/138（87.7%）的类名是模板容器**（?$DynamicVectorClass@ / ?$VectorClass@ / ?$TypeList@ / ?$List@ …），典型位移 32/36/56/1644/1668/6020；"该函数内另有主视图装表"这一判别式**实测不具区分力**（违例 71/119 有、满足 90/404 有），故不采纳，如实记为未取得更强判别式。结论：**单 COL 家族上的 EQUAL 不成立不是律错，而是域不适配**。

**E · symbols.json col_va 语义降级（R275 的 954/954 需改 860/954）.** symbols 的 954 个 vtable_va 全在 census 1214 张里（子集成立），但与"主视图 954 张"既不等也不互含：**|S − 主视图| = 12、|主视图 − S| = 12**。12 条落在次视图上的记录全部是 Locomotion 家族（Drive/DropPod/Fly/Hover/Locomotion/Jumpjet/Mech/Rocket/Ship/Teleport/Tunnel/Walk），其 col_va 取 CHD 里 offset 为 4 或 24 的次视图；对应缺失的 12 张主视图 vtable 是 0x7e7f7c/0x7e8344/0x7e8ac0/0x7eadc8/0x7eaec0/0x7ece34/0x7edc38/0x7f0be8/0x7f2e58/0x7f50cc/0x7f5af0/0x7f6ac4。这 12 条与 R275 说的"88 条 col_va != dword[vt-4]"**不是同一集合**（88 条的 dword[vt-4] 偏移分布 {0:82, 4:6}）。col_va 精确语义：**860 条**是其 CHD 里**唯一的 offset-0 COL**（真主视图 COL）、**94 条**指向非零偏移视图（12:76、24:6、1728:1、21784:3、4:1、44:1）⇒ R275 的"col_va 恒等于家族最小地址主视图 COL，954/954"成立的是 **860/954**；"家族地址最小的 COL"在此处不等价于"主视图 COL"。后续凡把 col_va 当该 vtable 的 COL 用，须先在 94 类上改读 dword[vt-4]。

**F · 子代理.** #923 hy4flash-free/exec 23 轮（census 独立复算 1216/1214/954 一致，H3/H5 分类，CHD 成员名命中 6/421 vs 反控 28/135）；#924 hy4flash-free/exec 17 轮（两块区间独立 dump，VA/文件偏移两口径搜索均未命中，判"记账字段"，被 A1/A2/A3 的 RVA 口径取代）；#926 deepseek/audit 50 轮配额内交付（C1 成立、C2/C4 部分成立并给出两处降级、C3 成立、C5 部分成立且 (a)(b) 两解释被其证伪），主会话对 5 条逐条复算全部一致，两处降级已写入 A1/A4。
"""
newtxt = txt.rstrip('\n') + '\n' + SEC
newb = newtxt.encode('utf-8')
ck('R2 新 CR 与旧相同（CR 只在既有 1081 处）', newb.count(b'\r') == 1081, newb.count(b'\r'))
ck('R3 新节数 308 且末节 2.320',
   len(re.findall(r'^## (2\.\d+)', newtxt, re.M)) == 308 and
   re.findall(r'^## (2\.\d+)', newtxt, re.M)[-1] == '2.320')
open(RC, 'wb').write(newb)
chk = open(RC, 'rb').read()
ck('R4 回读 CR=1081 且含 2.320', chk.count(b'\r') == 1081 and b'## 2.320' in chk,
   (chk.count(b'\r'), len(chk)))
print('R14 bytes %d -> %d' % (len(old), len(chk)))

# ---------------- LEDGER §1373 ----------------
LED = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
old2, dst2 = bak(LED, 'LED')
ck('L0 LEDGER CR=337', old2.count(b'\r') == 337, old2.count(b'\r'))
t2 = old2.decode('utf-8')
s2 = re.findall(r'^## (§\d+)', t2, re.M)
ck('L1 831 节且末节 §1372', len(s2) == 831 and s2[-1] == '§1372', (len(s2), s2[-1]))
SEC2 = """
## §1373 · R276 .detour 描述符全解 + COL+4 = RTTI mdisp（主视图 954 / 次视图 260）+ 装表位移律修正表 + symbols.json col_va 语义降级 860/954

**描述符（文件偏移 0x497000 直读）.** 16 dword = 0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0。**[+0x10]/[+0x14] = 0x40f0e0/0x140 是 RVA + 长度**，目标 VA 0x80f0e0（.rdata、fileoff 0x40f0e0、raw 可读），0x140 = 16 x 20 = 完整 **IMAGE_IMPORT_DESCRIPTOR 数组**（15 条命名记录 + 全零终止项；FirstThunk 依次 0x3e10d0 / 0x3e1394 / 0x3e1058 / 0x3e1000 / 0x3e138c / 0x3e15c8 / 0x3e135c / 0x3e1528 / 0x3e1540 / 0x3e1048 / 0x3e1050 / 0x3e1518 / 0x3e1028 / 0x3e10b4 / 0x3e1590；DLL 名 KERNEL32/USER32/GDI32/ADVAPI32/SHELL32/ole32/OLEAUT32/WINMM/WSOCK32/DDRAW/DSOUND/VERSION/COMCTL32/IMM32/binkw32），与 pefile 活动导入表按 DLL 名对齐后 FirstThunk **15/15 相等**，活动表多出的正是 xyr.dll ⇒ **注入器带进来的原始导入描述符表副本**。**[+0x20]/[+0x24] = 0x3e1000/0x608 与 PE DD[12] IAT 的 RVA/Size 逐位相等**；386 dword 中 339 条是 Hint/Name RVA（逐条读出函数名，339/339）、32 条 ordinal 位、15 条 0 ⇒ **宿主 IAT**。**[+0x08]=[+0x0c]=0x25c0** 是 .detour 内新导入描述符表偏移（DD[1] RVA 0x7955c0 − 0x793000；DD[1] Size 0x154 = 17 x 20），16 条记录比原表多一条 xyr.dll，且 0x25c0 + 0x154 + 4 = 0x2718 = 节 vsize。**[+0x28]=0x793000** 为 .detour 自身 RVA；**[+0x2c]=0x108** 为嵌套于 .detour+0x40 的 MZ 头的 e_lfanew（**订正 R275 的"存根自身 DOS 头"说法：段首不是 DOS 头**），**[+0x00]=0x40** 为该 MZ 相对描述符起点的偏移。**[+0x04]=0x727444 仍未定性**：整镜像小端 1 次、非文件大小、按 VA 落 .text 中段、按 RVA 落 .data 零填充尾、非 crc32/adler32/sum/xor 六区任一值、不等于任何节字段或其和差；唯一相容解释为"载荷拷进 .data 零填充尾的目标 RVA"（+0x2718 = 0x729b5c < .data 尾 0x779be4）但载荷内零引用，只记候选。

**载荷 372 条自相对 dword 分解.** 落在 [0x793000,0x795718) 的 dword 373 条，减 .detour+0x28 自基址 = **372** = **339** 条宿主 IAT 的 RVA 值型 **ILT 槽**（逐 DLL 全命中：KERNEL32 162 / USER32 96 / GDI32 22 / ADVAPI32 9 / SHELL32 1 / ole32 15 / WINMM 5 / DDRAW 1 / VERSION 3 / IMM32 6 / binkw32 13）+ **33** 条新描述符表自身字段（OFT/Name/FT 落 .detour 内者），339 + 33 = 372 **无剩余**。反控：ImageBase 为基 0 命中；.text RVA 为基 7 条全在描述符区非指针。

**COL+4 = RTTI mdisp.** COL = (dword[0]=0 签名槽, dword[4]=**mdisp**, dword[8]=0, dword[0xc]=td, dword[0x10]=CHD)；CHD = (dword[4]=attr ∈ {0,1,5}, dword[8]=n, dword[0xc]=BCD 数组)；BCD 20 字节 = (td, nContained, **mdisp**, pdisp, vdisp)。5302 条 BCD：**vdisp 全 0、pdisp 全 0xffffffff**、mdisp 非零 1498 条（4/8/12/24/36/40/44/172/240/248/1728/21784，全 4 的倍数）；CHD 955 个、1216 个 COL 引用、261 次共享。COL+4 在自己 CHD 的 mdisp 集合内 **1214/1216**（例外 bad_cast / _com_error，CHD 基类数 0）；+4 反控 158/262、随机他 CHD 74/262。**954 条 COL+4==0 为主视图**（其 CHD 中 mdisp=0 的 BCD 带本类 td，954/954）；**260 条 COL+4!=0 为接口次视图**，按 RTTI 归属 INoticeSink 81 / INoticeSource 78 / IRTTITypeInfo 78 / ILocomotion 12 / IPiggyback 6 / IFlyControl 1 / ILinkStream 1 / IConnectionPointContainer 1 / IPublicHouse 1 / IHouse 1，独立第二证据线为**次视图虚函数数按接口恒定**（1 / 1 / 6 / 50 / 8 / 9 / 5 / 5 / 9 / 15，**260/260**）。每 CHD 偏移集合 ⊆ 其 mdisp 集合 954/955，每 CHD 恰 1 个 offset-0 COL。案例 AircraftClass 五视图 1728/12/8/4/0：0x413d87/0x413d8d/0x413d94/0x413d9b/0x413da2 与 0x41408a..0x4140a4、0x41b4e1..0x41b4fb 三处构造各五条逐个对齐，虚函数数 341/9/1/1/6。

**装表位移律修正（自抓测量缺陷）.** R275 的 store 正则只收十六进制位移，而 capstone 对 **<0xa 的位移打印十进制**，故位移 0..9 的装表站点被丢弃 **773** 条（4:383、8:390）；修正后 mov-imm 装表 **4951 → 5724**、esp 基址 1112 → 1188。修正表：multi-COL + root-reg **284 组 EQUAL 284 / 违例 0**（CONSIST 同）；multi-COL + raw-reg 209/208/1；single-COL + root-reg 529/391/**138**（CONSIST 437/92）；single-COL + raw-reg 539/384/155。旧解析 multi-COL root-reg 252/252/0、single-COL 526/391/135 ⇒ **R275 的"254 组 0 违例"落在旧解析 CONSIST 口径、可复现但偏低 32 组**。单 COL 138 组违例中 **121 组（87.7%）是模板容器类**，"该函数内另有主视图装表"判据**无区分力**（71/119 vs 90/404）⇒ **单 COL 上的 EQUAL 失效属域不适配，非律错**。

**symbols.json col_va 降级.** 954 个 vtable_va 全在 census（子集成立），但与主视图 954 张 **|S−主| = 12、|主−S| = 12**；12 条落次视图者全为 Locomotion 家族（Drive/DropPod/Fly/Hover/Locomotion/Jumpjet/Mech/Rocket/Ship/Teleport/Tunnel/Walk），对应缺失的 12 张主视图为 0x7e7f7c/0x7e8344/0x7e8ac0/0x7eadc8/0x7eaec0/0x7ece34/0x7edc38/0x7f0be8/0x7f2e58/0x7f50cc/0x7f5af0/0x7f6ac4；该 12 条与 R275 的"88 条"**不是同一集合**。col_va 精确语义：**860 条**为其 CHD 的唯一 offset-0 COL、**94 条**指向非零偏移视图（12:76、24:6、1728:1、21784:3、4:1、44:1）⇒ R275 的"954/954"应为 **860/954**；把 col_va 当该 vtable 的 COL 用须先在 94 类上改读 dword[vt-4]。
"""
newtxt2 = t2.rstrip('\n') + '\n' + SEC2
newb2 = newtxt2.encode('utf-8')
ck('L2 新 CR 与旧相同', newb2.count(b'\r') == 337, newb2.count(b'\r'))
ck('L3 节数 832 且末节 §1373',
   len(re.findall(r'^## (§\d+)', newtxt2, re.M)) == 832 and
   re.findall(r'^## (§\d+)', newtxt2, re.M)[-1] == '§1373')
open(LED, 'wb').write(newb2)
chk2 = open(LED, 'rb').read()
ck('L4 回读 CR=337 且含 §1373', chk2.count(b'\r') == 337 and b'## \xc2\xa71373' in chk2,
   (chk2.count(b'\r'), len(chk2)))

# ---------------- LEAD_LOCK RM ----------------
LL = ROOT + '/lead/LEAD_LOCK'
old3, dst3 = bak(LL, 'LL')
ck('K0 LOCK CR=137', old3.count(b'\r') == 137, old3.count(b'\r'))
t3 = old3.decode('utf-8')
s3 = re.findall(r'^## (R[A-Z]) ·', t3, re.M)
ck('K1 末段是 RL', s3[-1] == 'RL', s3[-3:])
SEC3 = """
## RM · R276 .detour 描述符全解（[+0x10] = 原始导入描述符数组 / [+0x20] = PE DD[12] IAT / [+0x08] = 新导入表 0x25c0 / [+0x28] = .detour RVA / [+0x2c] = 嵌套 MZ 的 e_lfanew）+ 372 条自相对 dword = 339 ILT 槽 + 33 描述符字段 + COL+4 = RTTI mdisp（主视图 954 / 次视图 260，接口虚函数数 260/260 定值）+ 装表位移律修正（十进制位移丢失 773 条，4951→5724）+ symbols.json col_va 降级 860/954

**A · 描述符（文件偏移 0x497000 直读）.** 0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0。**[+0x10]/[+0x14] = RVA + 长度**，目标 VA 0x80f0e0（.rdata，fileoff 0x40f0e0），0x140 = 16 x 20 = **IMAGE_IMPORT_DESCRIPTOR 数组**：15 条命名记录 + 全零终止项，FirstThunk 依次 0x3e10d0 / 0x3e1394 / 0x3e1058 / 0x3e1000 / 0x3e138c / 0x3e15c8 / 0x3e135c / 0x3e1528 / 0x3e1540 / 0x3e1048 / 0x3e1050 / 0x3e1518 / 0x3e1028 / 0x3e10b4 / 0x3e1590，DLL 名 KERNEL32 / USER32 / GDI32 / ADVAPI32 / SHELL32 / ole32 / OLEAUT32 / WINMM / WSOCK32 / DDRAW / DSOUND / VERSION / COMCTL32 / IMM32 / binkw32；与 pefile 活动导入表**按 DLL 名对齐后 FirstThunk 15/15 相等**，活动表多出的正是 xyr.dll ⇒ 注入器带进来的**原始导入描述符表副本**。**[+0x20]/[+0x24] = 0x3e1000/0x608 与 PE DD[12] IAT 的 RVA/Size 逐位相等**；386 dword = 339 条 Hint/Name RVA（逐条读出函数名 339/339）+ 32 条 ordinal 位 + 15 条 0 ⇒ **宿主 IAT**。**[+0x08]=[+0x0c]=0x25c0** 为 .detour 内**新导入描述符表**偏移（DD[1] 0x7955c0 − 0x793000，Size 0x154 = 17 x 20），16 条记录比原表多 xyr.dll，且 0x25c0 + 0x154 + 4 = 0x2718 = 节 vsize。**[+0x28]=0x793000** 为 .detour 自身 RVA；**[+0x2c]=0x108** 为**嵌套于 .detour+0x40 的 MZ 头**（fileoff 0x497040）的 e_lfanew（订正 R275「存根自身 DOS 头」措辞：段首不是 DOS 头），**[+0x00]=0x40** 为该 MZ 相对描述符起点的偏移。**[+0x04]=0x727444 仍未定性**：整镜像小端仅 1 次（自身）、非文件大小、按 VA 落 .text 中段（VA%16=4）、按 RVA 落 .data 零填充尾、非 crc32/adler32/sum/xor 对整文件/前 0x497000/.text/.rdata/.data/IAT/描述符块任一值、不等于任何节字段或其和差；唯一相容解释为「载荷拷进 .data 零填充尾的目标 RVA」（+0x2718 = 0x729b5c < 0x779be4）但载荷内零引用。

**B · 372 条自相对 dword.** 落在 [0x793000,0x795718) 的 dword 373 条，减 .detour+0x28 自基址 = **372** = **339** 条 RVA 值型 **ILT 槽**（逐 DLL 全命中 KERNEL32 162 / USER32 96 / GDI32 22 / ADVAPI32 9 / SHELL32 1 / ole32 15 / WINMM 5 / DDRAW 1 / VERSION 3 / IMM32 6 / binkw32 13）+ **33** 条新描述符表字段（OFT/Name/FT 落 .detour 内者），339 + 33 = 372 无剩余。反控：ImageBase 为基 0 命中、.text RVA 为基 7 条全在描述符区非指针。

**C · COL+4 = RTTI mdisp.** COL = (0 签名槽, dword[4]=**mdisp**, 0, td, CHD)；CHD = (attr ∈ {0,1,5}, n, BCD 数组)；BCD 20 字节 = (td, nContained, **mdisp**, pdisp, vdisp)。5302 条 BCD 中 **vdisp 全 0、pdisp 全 0xffffffff**、mdisp 非零 1498 条（4/8/12/24/36/40/44/172/240/248/1728/21784，全 4 的倍数）；CHD 955 个、1216 COL 引用、261 次共享。COL+4 在自己 CHD mdisp 集合内 **1214/1216**（例外 bad_cast / _com_error，基类数 0）；+4 反控 158/262、随机他 CHD 74/262。**954 条 COL+4==0 = 主视图**（CHD 中 mdisp=0 的 BCD 带本类 td，954/954）；**260 条 COL+4!=0 = 接口次视图**，RTTI 归属 INoticeSink 81 / INoticeSource 78 / IRTTITypeInfo 78 / ILocomotion 12 / IPiggyback 6 / IFlyControl 1 / ILinkStream 1 / IConnectionPointContainer 1 / IPublicHouse 1 / IHouse 1；独立第二证据线为**次视图虚函数数按接口恒定**（1 / 1 / 6 / 50 / 8 / 9 / 5 / 5 / 9 / 15，**260/260**）。每 CHD 偏移集合 ⊆ mdisp 集合 954/955、每 CHD 恰 1 个 offset-0 COL。案例 AircraftClass（1728/12/8/4/0）：0x413d87 [esi+0]←0x7e22a4 / 0x413d8d [ebp+0]←0x7e2288（ebp 前有 lea）/ 0x413d94 [esi+8]←0x7e2280 / 0x413d9b [esi+12]←0x7e2278 / 0x413da2 [esi+1728]←0x7e2250，另两处 0x41408a..0x4140a4、0x41b4e1..0x41b4fb 同样五条对齐，虚函数数 341/9/1/1/6。

**D · 装表位移律修正（自抓测量缺陷）.** R275 store 正则只收十六进制位移，capstone 对 **<0xa 的位移打印十进制**，故位移 0..9 的站点被丢 **773** 条（4:383、8:390）⇒ mov-imm 装表 **4951 → 5724**、esp 基址 1112 → 1188。修正表：multi-COL root-reg **284 组 EQUAL 284 / 违例 0**；multi-COL raw-reg 209/208/1；single-COL root-reg 529/391/**138**（CONSIST 437/92）；single-COL raw-reg 539/384/155。旧解析 multi-COL 252/252/0、single-COL 526/391/135 ⇒ **R275 的 254 组 0 违例落在旧解析 CONSIST 口径、可复现但偏低 32 组**。138 组单 COL 违例中 **121 组（87.7%）为模板容器类**，「该函数内另有主视图装表」判据**无区分力**（71/119 vs 90/404）⇒ **单 COL 上 EQUAL 失效属域不适配，非律错**。

**E · symbols.json col_va 降级.** 954 个 vtable_va 全在 census（子集成立），但与主视图 954 张 **|S−主| = 12、|主−S| = 12**；12 条落次视图者全为 Locomotion 家族（Drive/DropPod/Fly/Hover/Locomotion/Jumpjet/Mech/Rocket/Ship/Teleport/Tunnel/Walk），对应缺失的 12 张主视图 0x7e7f7c/0x7e8344/0x7e8ac0/0x7eadc8/0x7eaec0/0x7ece34/0x7edc38/0x7f0be8/0x7f2e58/0x7f50cc/0x7f5af0/0x7f6ac4；与 R275 的「88 条」**非同一集合**。col_va 精确语义：**860 条**为 CHD 唯一 offset-0 COL、**94 条**指向非零偏移视图（12:76、24:6、1728:1、21784:3、4:1、44:1）⇒ **R275 的 954/954 应为 860/954**。
"""
newtxt3 = t3.rstrip('\n') + '\n' + SEC3
newb3 = newtxt3.encode('utf-8')
ck('K2 新 CR 与旧相同', newb3.count(b'\r') == 137, newb3.count(b'\r'))
ck('K3 末段 RM', re.findall(r'^## (R[A-Z]) ·', newtxt3, re.M)[-1] == 'RM')
open(LL, 'wb').write(newb3)
chk3 = open(LL, 'rb').read()
ck('K4 回读 CR=137 且含 RM', chk3.count(b'\r') == 137 and b'## RM \xc2\xb7' in chk3,
   (chk3.count(b'\r'), len(chk3)))

print('FAILS', fails)
if fails:
    sys.exit(1)
