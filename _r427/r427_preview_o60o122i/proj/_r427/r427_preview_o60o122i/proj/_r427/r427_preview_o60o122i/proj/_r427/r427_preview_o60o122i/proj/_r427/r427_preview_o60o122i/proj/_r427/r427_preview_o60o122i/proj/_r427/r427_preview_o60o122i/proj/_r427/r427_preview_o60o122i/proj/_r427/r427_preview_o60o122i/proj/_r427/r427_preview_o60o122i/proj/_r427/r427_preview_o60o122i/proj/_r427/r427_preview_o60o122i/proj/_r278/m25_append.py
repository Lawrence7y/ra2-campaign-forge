# -*- coding: utf-8 -*-
"""R278 m25: four-document append with wx-exclusive backups, sha/CR assertions, readback verify."""
import os,hashlib,sys,shutil,time
ROOT='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
os.makedirs(BASE,exist_ok=True)
TAG=time.strftime('%Y%m%d_%H%M%S')
FILES={'R14':os.path.join(ROOT,'R14_COMMON.md'),
       'LED':'/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
       'LOCK':'/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',
       'BRD':os.path.join(ROOT,'STATUS_BOARD.md')}
EXP_CR={'R14':1081,'LED':337,'LOCK':137,'BRD':0}
def stats(p):
    b=open(p,'rb').read()
    return b.count(b'\r'), b.count(b'\n'), len(b), hashlib.sha256(b).hexdigest()
S0={k:stats(p) for k,p in FILES.items()}
for k,(cr,lf,sz,sha) in S0.items():
    assert cr==EXP_CR[k], (k,'CR',cr,EXP_CR[k])
    bak=os.path.join(BASE,'%s.before_R291_%s.bak'%(k,TAG))
    with open(bak,'xb') as f:            # exclusive create
        f.write(open(FILES[k],'rb').read())
    print('BACKUP',k,bak,sz,sha[:16])

R14 = """
## 2.346 · R291（harness 轮次 278）gamemd.exe 类元数据全景：TypeDescriptor/COL/CHD/vtable 四段式判据实测（988 TD / 1214 COL / 1275 候选表）+ AbstractTypeClass 与 AbstractClass 各四视图槽数定案（27/6/1/1 与 24/6/1/1，均给物理上界）+ 13 类 (0,27) 与 25 类 (0,24) 两个同构族 + INotice 两接口 vptr 死存储证否 + 间接调用位移普查 18937 条

**A · 判据与全局计数（实测，非估计）.** 四段式：TypeDescriptor（pTD）以 +0 处 dword == 0x7f9594 为魔数、+8 起为 .?AV 类名；BaseClassDescriptor（BCD）字段为 +0 pTD / +4 类名长 / +8 mdisp / +0xc pdisp / +0x10 vdisp / +0x14 attr；ClassHierarchyDescriptor（CHD）+8 = 基类个数 n、+0xc = BaseClassArray；CompleteObjectLocator（COL）+4 = offset、+0xc = pTD、+0x10 = pCHD。vtable 判据：T 处的 dword 序列属某类，当且仅当 u32(T-4) 是 COL。全 .rdata/.data 扫描实测 TD 988 个、COL 1214 个（去重类名 954）、满足 u32(T-4)==COL 的候选表 1275 张。正控：u32(0x7e1ffc)=0x7fb210；u32(0x7e1fdc-4)=0x7fb190 且其 TD 为 .?AVAbstractTypeClass@@；TD 0x817808 魔数 0x7f9594 名字 .?AVAbstractTypeClass@@。反控：0x7fb1b4 不是 COL 而是 COL 0x7fb1a8 的 pTD 字段本体（其 +0xc 才是 0x817808）；0x7e1f20 不是 4 字节对齐合法 COL；0x7fb260 之后的 0x7e2070 落在 .text 故 0x7e206c 处 0x7fb260 不是第 28 个槽。

**B · AbstractTypeClass 四视图定案.** 四个 COL 实测 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset 依次 0 / 4 / 8 / 12，pTD 同 0x817808，pCHD 同 0x7fb200。对应 vtable 0x7e2000（27 槽，终止词 0x7fb260）/ 0x7e1fe4（6 槽，终止 0x7fb210）/ 0x7e1fdc（1 槽，0x410580，终止 0x7fb1a8）/ 0x7e1fd4（1 槽，0x410590，终止 0x7fb190）。27 是**物理上界**：0x7e206c 处 dword = 0x7fb260，即 BSurface 的 COL（pTD 0x817818 → .?AVBSurface@@、offset 0），紧随的 0x7e2070 = 0x411650 是 BSurface view0 slot0 —— 相邻类的 COL 与表把边界钉死，不存在"按口径截断"。

**C · AbstractClass 四视图定案.** COL 0x7fb118 / 0x7fb008 / 0x7faff0 / 0x7fafd8，offset 0 / 4 / 8 / 12，pTD 同 0x8177c8，pCHD 同 0x7fb108；vtable 0x7e1f50（24 槽）/ 0x7e1f34（6 槽）/ 0x7e1f2c（1 槽 0x410580）/ 0x7e1f24（1 槽 0x410590）。24 同样是物理上界：0x7e1fb0 = 0x7fb160 是 .?AVINoticeSource@@ 的 COL（offset 0）。⇒ 上一轮"视图 0 上界静态未定"一项，对这两个类已收口；CampaignClass 的 27 仍是**无物理边界**（0x7e4a94 = 0x0），只能靠同构族一致性支撑。

**D · CHD mdisp 与"接口与视图分离".** ATC CHD 0x7fb200 n=9、BCA 0x7fb1d8，九个 BCD 的 mdisp 序列 0,0,0,0,0,4,4,8,12；AC CHD 0x7fb108 n=8、BCA 0x7fb0e0，序列 0,0,0,0,4,4,8,12（两个 CHD 共享同一批 BCD 对象，AC 少 AbstractTypeClass 那一条）。mdisp=8 的 BCD 是 .?AVINoticeSink@@（pTD 0x816b38）、mdisp=12 是 .?AVINoticeSource@@（pTD 0x8177e8）。两组接口**各自拥有独立 1 槽表**：0x7e1fbc（RTTI .?AVINoticeSink@@，slot0 = 0x4c9150）与 0x7e1fb4（.?AVINoticeSource@@，slot0 = 0x4c9150），而对象 +8/+0xc 实挂的是 0x7e1f2c / 0x7e1f24（AbstractClass 的视图 8/12，slot0 = 0x410580 / 0x410590）。三者字节：0x4c9150 = 33 c0 c3（xor eax,eax; ret），0x410580 = 32 c0 c2 08 00（xor al,al; ret 8），0x410590 = c2 04 00（ret 4）。

**E · 视图 4 与视图 8/12 的血缘.** 视图 4 六槽在 ATC / CampaignClass / AbstractClass 三者**完全相同**：0x4105e0 / 0x4105f0 / 0x410600 / 0x410210 / 0x410220 / 0x410230（前三个是 sub [esp+4],4 后 jmp 0x410260 / 0x410300 / 0x410310 的 stdcall thunk）。13 个 (0,27) 类里只有 HouseTypeClass 换掉前三槽（0x5139e0 / 0x5139f0 / 0x513a00），后三槽 13 类全同。视图 8 slot0 在 13 类里恒为 0x410580、视图 12 slot0 恒为 0x410590，两表槽数恒为 1。

**F · 两个同构族（类级计数，实测）.** 形态 (0,27)(4,6)(8,1)(12,1) 且**恰只有这四个 offset** 的类 13 个：AbstractTypeClass / AITriggerTypeClass / CampaignClass / HouseTypeClass / ScriptTypeClass / SideClass / TagTypeClass / TaskForceClass / TeamTypeClass / TiberiumClass / TriggerTypeClass / WarheadTypeClass / WeaponTypeClass。形态 (0,24)(4,6)(8,1)(12,1) 恰四 offset 的类 25 个；若放宽为"含这四个 offset 的超集"则 26 个（多出 .?AVHouseClass@@，它另有 offset 36/40/44 三张表）。全部 offset-0 表的终止词普查：落在下一个 COL 上 719 张、为 0 值 186 张、指向 .data 4 张、其它非指针值 102 张（后者全部是 .text 中把表尾与指令流混读的产物，属口径边界而非表项）。

**G · 三个构造器里的 INotice vptr 死存储.** 0x410170 在 0x410174 写 [this+8]=0x7e1fbc、0x41017b 写 [this+0xc]=0x7e1fb4，随后同块 0x4101a5 / 0x4101ac 覆盖为 0x7e1f2c / 0x7e1f24，两次写之间 call/jmp 计数 0；0x4101c0 同理（0x4101c2/0x4101c9 → 0x4101dd/0x4101e4）；0x6e8000 同理（0x6e8008/0x6e800f → 0x6e804c/0x6e8053），且后者在 0x6e807e..0x6e8092 再把 +0/+4/+8/+0xc 覆盖成 0x7f4680/0x7f4664/0x7f465c/0x7f4654（TaskForceClass 四视图）⇒ 0x6e8000 是派生类构造器且内联了基类构造，不是 AbstractClass 的同级构造器。0x4101f0 是四写无 INotice 的短构造器（0x7e1f50/0x7e1f34/0x7e1f2c/0x7e1f24，ret 无操作数）。

**H · 间接调用位移普查（口径声明）.** insn.tsv 全表 `call/jmp dword ptr [reg(+disp)]` 共 18937 条、341 个不同 disp 组。其中恰对应虚表槽位的 27 个 disp（0x00..0x68 步长 4）合计 11359 条，非槽位 disp 7578 条（多为成员指针与多级解引用）。27 个槽位分项：0x00 819 / 0x04 659 / 0x08 1714 / 0x0c 1527 / 0x10 1328 / 0x14 274 / 0x18 367 / 0x1c 142 / 0x20 358 / 0x24 205 / 0x28 140 / 0x2c 1114 / 0x30 146 / 0x34 201 / 0x38 125 / 0x3c 119 / 0x40 233 / 0x44 133 / 0x48 931 / 0x4c 123 / 0x50 37 / 0x54 83 / 0x58 80 / 0x5c 166 / 0x60 235 / 0x64 49 / 0x68 51。**解析陷阱**：capstone 把 <=9 的位移打成十进制（`[eax + 8]`）、>=0x0a 打成十六进制（`[eax + 0xc]`），首版只匹配 0x 前缀，导致 disp 0x04/0x08 记零、27 槽合计被低估 809 —— 已订正。

**I · MIX 家族（承 R290 的 0x530000）.** 0x5301a0 = 扩展版 MIX 登记器：0x5301c4 push 0x82668c "EXPANDMD%02d.MIX" 按序号循环登记进 0x884d90（0x530249 读向量 / 0x530253 取地址），随后依次建立 RA2MD.MIX(0x82667c)→0x884df8、RA2.MIX(0x826674)→0x884dfc、CACHEMD.MIX(0x82665c)→0x884e48、CACHE.MIX(0x826650)→0x884e4c、LOCALMD.MIX(0x826644)→0x884e50、LOCAL.MIX(0x826638)→0x884e54，每个全局各两条写（建表 + 兜底）。**0x5304a0 不是函数入口**：0x53049f 处是 8d 4c 24 10（lea ecx,[esp+0x10]）的中间字节；真实后继函数是 0x530460（81 ec 98 01 00 00 = sub esp,0x198），即主游戏 MIX 批量装载器（CONQMD.MIX / GENERMD.MIX / GENERIC.MIX / ISOGENMD.MIX / ISOGEN.MIX / CONQUER.MIX / CAMEOMD.MIX / CAMEO.MIX / MAPS%02d.MIX / MULTIMD.MIX / THEMEMD.MIX / MOVMD%02d.MIX 分段落全局）。0x5b3c20 构造的 MixFileClass 对象 0x28 字节、vptr 0x7edf50（RTTI .?AVMixFileClass@@，COL 0x7edf4c），字段：+0x00 vptr / +0x04,+0x08 链表指针（挂 0xabeff0 根，该根 5 处引用 0x5b3ae2 / 0x5b3b91 / 0x5b3ba3 / 0x5b3bb2 / 0x5b3de2）/ +0x0c 文件名字符串 / +0x10,+0x11,+0x12 标志字节 / +0x14,+0x18 头字段 / +0x1c 子表 / +0x20 指针 / +0x24 计数。0x7d5408 = strlen(0x7d15a0) → malloc(0x7c9430, len+1) → strcpy 类(0x7d4bf0)，入参 NULL 返回 NULL ⇒ 返回**堆拷贝字符串指针**；全文件 call 35 处、jmp 0 处，第一条用途即 0x5b3c95 → 0x5b3c9d 写 [esi+0xc]。

**J · 复算与控制.** _r278/m22_final.py 45 项 PASS / 0 FAIL；_r278/m17_gate.py 83 项 PASS / 0 FAIL；_r278/m23_recalc_audit.py 8 项 PASS；_r278/m18_mixrecalc.py 39 项 PASS（对执行卡 F 的逐条复算）。正控：四 COL 的 u32(T-4) 等式、两处物理上界（0x7fb260 / 0x7fb160）、CHD mdisp 两串、视图 4 六槽三处相同、13 类视图 8/12 常量、三条死存储无 call、18937 与 27 槽合计 11359、七个 MIX 字符串与 push 点。反控：0x7fb1b4 非 COL、0x7e1f20 非 COL、0x7e4a94 == 0（CampaignClass 无物理边界）、0x5304a0 非指令起点、0x410580 ≠ 0x4c9150 语义（前者只清 AL，后者清 EAX）。跨家族审计（deepseek，#1022）P1..P9 全 CONFIRMED，三条收窄经复算采纳：① 0x6e8000 是派生构造器；② 18937 是全体位移总数、与 27 槽分项 11359 不是同一口径；③ 视图 4 的 "6 槽" 只对本族成立（全镜像 n 集合为 {0,5,6,50}）。

**K · 自抓缺陷 4 条.** ① 首版把 COL 指针自身的 +4 读成 offset（应为 u32(u32(c)+4)），致 offset-0 终止词普查全空，已订正；② 首版 BCD 字段按 +0xc=mdisp / +0x10=pdisp 读，九个 mdisp 全读成 0xffffffff，订正为 +4=ncb / +8=mdisp / +0xc=pdisp / +0x10=vdisp；③ 首版 24 族计数报 25，复算为 26 后查明差异来源是"恰四 offset"与"含四 offset 的超集"两种口径（HouseClass 另有 36/40/44），最终以**恰四 offset** 定 25、并同时记下超集 26；④ 首版位移普查只匹配 0x 十六进制位移，漏掉 capstone 的十进制小位移（disp 4/8 记零、合计少 809），已订正并写入 H 节的口径声明。

**L · 未取得.** ① 视图 0 的 27/24 槽中各槽的业务命名（本轮只完成计数与上界，未做语义命名）；② mdisp 8/12 两接口在运行期是否真被调用（静态只见 vptr 与 1 槽空实现，未见 lea reg,[reg+8]/[reg+0xc] 后接 call [reg] 的调用形，命中 0 条）；③ 0x530460 内各 MIX 段落的先后依赖与失败回退；④ MixFileClass +0x1c 子表的元素类型与 +0x14/+0x18 头字段的确切含义；⑤ 102 张"表尾落在 .text 指令流"的表（ShapeButtonClass / DropPodLocomotionClass 等）是否真是表 —— 需按其它判据另立。
"""

LED = """
## §1399 · R291 类元数据四段式判据与两个四视图族的槽数定案（ATC 27/6/1/1 + AC 24/6/1/1，均带物理上界）＋ 全局 RTTI 普查（988 TD / 1214 COL / 1275 候选表）＋ INotice vptr 死存储 ＋ 位移普查 18937（27 槽分项 11359）＋ MIX 家族 0x5301a0 与 0x530460 定性

- **判据**：pTD 魔数 0x7f9594（+8 为 .?AV 名）；BCD = {+0 pTD, +4 名长, +8 mdisp, +0xc pdisp, +0x10 vdisp, +0x14 attr}；CHD = {+8 n, +0xc BCA}；COL = {+4 offset, +0xc pTD, +0x10 pCHD}；vtable 判据 u32(T-4)==COL。全镜像：TD 988 / COL 1214 / 类名 954 / 候选表 1275。
- **AbstractTypeClass**：COL 0x7fb210(0) → T 0x7e2000 n=27；0x7fb1a8(4) → 0x7e1fe4 n=6；0x7fb190(8) → 0x7e1fdc n=1(0x410580)；0x7fb178(12) → 0x7e1fd4 n=1(0x410590)。**27 为物理上界**：0x7e206c = 0x7fb260 = BSurface COL(offset 0)，0x7e2070 = 0x411650 = BSurface view0 slot0。
- **AbstractClass**：COL 0x7fb118(0) → T 0x7e1f50 n=24；0x7fb008(4) → 0x7e1f34 n=6；0x7faff0(8) → 0x7e1f2c n=1；0x7fafd8(12) → 0x7e1f24 n=1。**24 为物理上界**：0x7e1fb0 = 0x7fb160 = INoticeSource COL(offset 0)。
- **CampaignClass**：0x7e4a28 n=27 但 0x7e4a94 = 0x0 ⇒ 无物理边界，仅靠 13 类同构族一致性支撑（此前"上界未定"一条对 ATC/AC 已收口，对 CC 收窄为"确无边界"）。
- **CHD**：ATC 0x7fb200 n=9 mdisp 0,0,0,0,0,4,4,8,12；AC 0x7fb108 n=8 mdisp 0,0,0,0,4,4,8,12（共享同一批 BCD，AC 少 ATC 那一条）。
- **接口与视图分离**：INoticeSink 自有表 0x7e1fbc、INoticeSource 自有表 0x7e1fb4，两者 slot0 均 0x4c9150（33 c0 c3）；对象 +8/+0xc 实挂 0x7e1f2c / 0x7e1f24（slot0 = 0x410580 `32 c0 c2 08 00` / 0x410590 `c2 04 00`）。
- **死存储**：0x410170 / 0x4101c0 / 0x6e8000 三个构造器先写 INotice 两表再同块覆盖，区间内 call/jmp = 0；0x6e8000 末端 0x6e807e..0x6e8092 覆盖为 TaskForceClass 四表 ⇒ 派生构造器内联基类构造。
- **同构族**：恰 (0,27)(4,6)(8,1)(12,1) 的类 13 个；恰 (0,24)(4,6)(8,1)(12,1) 的类 25 个（放宽为含四 offset 则 26，HouseClass 另有 36/40/44）。视图 4 六槽 0x4105e0/0x4105f0/0x410600/0x410210/0x410220/0x410230 在 ATC/CC/AC 全同，仅 HouseTypeClass 换前三。
- **位移普查**：call/jmp [reg(+disp)] 18937 条 / 341 组；27 个槽位 disp 合计 11359（0x00 819、0x04 659、0x08 1714、0x0c 1527、0x10 1328、0x2c 1114、0x48 931 …），非槽位 7578。口径陷阱：capstone 小位移打十进制。
- **MIX 家族**：0x5301a0 = EXPANDMD%02d.MIX 循环 + RA2MD/RA2/CACHEMD/CACHE/LOCALMD/LOCAL 六全局登记（0x884df8/dfc/e48/e4c/e50/e54）；**0x5304a0 非函数入口**（0x53049f 为 lea ecx,[esp+0x10] 的中间字节），真实后继 0x530460（sub esp,0x198）= 主游戏 MIX 批量装载器。MixFileClass 0x28 字节、vptr 0x7edf50、链根 0xabeff0 五引用。0x7d5408 = strlen→malloc→strcpy 返回堆拷贝串指针，call 35 / jmp 0。
- **复算**：m22_final 45/0、m17_gate 83/0、m23_recalc_audit 8/0、m18_mixrecalc 39/0 全 PASS；跨家族审计 P1..P9 全 CONFIRMED，三条收窄（0x6e8000 派生身份 / 18937 与 11359 不同口径 / 视图 4 六槽只对本族）已复算采纳。自抓缺陷 4 条（COL offset 读法、BCD 字段偏移、24 族两种口径、十进制位移漏统计）已订正。
"""

LOCK = """
## SD · R291（harness 轮次 278）· gamemd.exe 类元数据四段式判据闭环：988 TD / 1214 COL / 1275 候选表全局普查 + AbstractTypeClass(27/6/1/1) 与 AbstractClass(24/6/1/1) 双族槽数与物理上界 + 13/25 两个同构族 + INotice vptr 死存储 + 13800+ 位移普查口径订正 + MIX 家族 0x5301a0/0x530460 定性

**A · 开局问题与判据.** 上一轮把 ATC/CC 定为四视图但"视图 0 槽数上界静态未定"。本轮问题：视图 0 的槽数能否被**物理字节**钉死，而不是靠口径截断？判别观察两条：① 若表尾紧接的是另一类的 COL（u32(T+4n) 是合法 COL），则该 n 是硬边界；② 若表尾是 0x0 且其后无 COL，则该 n 只能靠同构族一致性支撑，必须如实标为"无物理边界"。判据全部可机械核验。

**B · 判据体系（四段式）.** pTD 以 +0 dword == 0x7f9594 为魔数、+8 起 .?AV/.?AU 名；BCD = {+0 pTD, +4 类名长, +8 mdisp, +0xc pdisp, +0x10 vdisp, +0x14 attr}；CHD = {+8 n, +0xc BCA}；COL = {+0 sig, +4 offset, +0xc pTD, +0x10 pCHD}；vtable 判据 u32(T-4) == COL。全 .rdata/.data 扫描实测：TD 988、COL 1214、去重类名 954、候选表 1275 张。**注意两处假阳性陷阱**：0x7fb1b4 满足"其 +0xc 是合法 pTD"却只是 COL 0x7fb1a8 的 pTD 字段本体（0x7fb1a8+0xc == 0x7fb1b4），必须用"u32(c+0x10) 也是合法 CHD"才能把它排除；0x7e1f20 不是 4 字节对齐的 COL 起点。

**C · AbstractTypeClass 四视图与 27 的硬上界.** COL 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset 0 / 4 / 8 / 12，pTD 同 0x817808，pCHD 同 0x7fb200。vtable 与槽数：0x7e2000 n=27（终止 0x7fb260）、0x7e1fe4 n=6（终止 0x7fb210）、0x7e1fdc n=1（0x410580，终止 0x7fb1a8）、0x7e1fd4 n=1（0x410590，终止 0x7fb190）。**27 是物理上界**：0x7e206c 处 dword = 0x7fb260，它是 .?AVBSurface@@ 的 COL（pTD 0x817818、offset 0），紧随的 0x7e2070 = 0x411650 正是 BSurface view0 slot0 —— 相邻类的 COL + 表把 27 夹死。上一轮"H 节自抓缺陷④/未取得①"中的"上界静态未定"一项就此撤销。

**D · AbstractClass 四视图与 24 的硬上界.** COL 0x7fb118 / 0x7fb008 / 0x7faff0 / 0x7fafd8，offset 0 / 4 / 8 / 12，pTD 同 0x8177c8，pCHD 同 0x7fb108。vtable 0x7e1f50 n=24（终止 0x7fb160）、0x7e1f34 n=6、0x7e1f2c n=1、0x7e1f24 n=1。0x7e1fb0 = 0x7fb160 是 .?AVINoticeSource@@ 的 COL（offset 0）⇒ 24 亦为物理上界。两个 CHD 共享同一批 BCD 对象：ATC n=9（mdisp 0,0,0,0,0,4,4,8,12，首个是 AbstractTypeClass 自身）、AC n=8（0,0,0,0,4,4,8,12，少首条）。

**E · 接口表与视图表是两套东西.** INoticeSink 自有 1 槽表 0x7e1fbc（RTTI .?AVINoticeSink@@），INoticeSource 自有 1 槽表 0x7e1fb4（.?AVINoticeSource@@），两者 slot0 均为 0x4c9150（33 c0 c3 = xor eax,eax; ret）。对象 +8 / +0xc 实际挂的是 0x7e1f2c / 0x7e1f24（AbstractClass 视图 8/12），slot0 为 0x410580（32 c0 c2 08 00 = xor al,al; ret 8）与 0x410590（c2 04 00 = ret 4）。三者语义不同：0x4c9150 清整个 EAX 且不调整栈，0x410580 只清 AL 并吃 8 字节参数，0x410590 是纯 ret 4。**mdisp 8/12 的消费者**：用 lea reg,[reg+8] / lea reg,[reg+0xc] 紧跟 call [reg] 的形态扫描全镜像，命中 0 条 ⇒ 静态下这两条接口只有 vptr 与空实现，没有任何调用点。

**F · 死存储证据链.** 0x410170（基类构造器）：0x410174 写 [this+8]=0x7e1fbc、0x41017b 写 [this+0xc]=0x7e1fb4，然后 0x4101a5 / 0x4101ac 覆盖为 0x7e1f2c / 0x7e1f24；两次写之间指令流 call/jmp 计数 0（窗口 0x410174..0x4101a5 内无 E8/E9/FF）。0x4101c0 同理（0x4101c2/0x4101c9 → 0x4101dd/0x4101e4）。0x6e8000 同理（0x6e8008/0x6e800f → 0x6e804c/0x6e8053），**且**末端 0x6e807e..0x6e8092 再把四槽覆盖成 0x7f4680/0x7f4664/0x7f465c/0x7f4654（TaskForceClass 四视图）⇒ 0x6e8000 是派生构造器、内联了基类构造；跨家族审计对此收窄成立，已复算。0x4101f0 是四写短构造器（0x7e1f50/0x7e1f34/0x7e1f2c/0x7e1f24，裸 ret）。

**G · 两个同构族的类级计数.** 恰 (0,27)(4,6)(8,1)(12,1) 的类 **13** 个：AbstractTypeClass / AITriggerTypeClass / CampaignClass / HouseTypeClass / ScriptTypeClass / SideClass / TagTypeClass / TaskForceClass / TeamTypeClass / TiberiumClass / TriggerTypeClass / WarheadTypeClass / WeaponTypeClass。恰 (0,24)(4,6)(8,1)(12,1) 的类 **25** 个；放宽为"含这四个 offset 的超集"则为 **26**（多 .?AVHouseClass@@，另有 offset 36/40/44 三张表）。两种口径必须分开写，混用会给出 25/26 两个都"对"的假象。视图 4 六槽 0x4105e0 / 0x4105f0 / 0x410600 / 0x410210 / 0x410220 / 0x410230 在 ATC / CC / AC 三处完全相同；13 类里只有 HouseTypeClass 换前三槽为 0x5139e0 / 0x5139f0 / 0x513a00，后三槽 13 类全同。视图 8 slot0 与视图 12 slot0 在 13 类里是常量 0x410580 / 0x410590。

**H · 终止词普查（口径边界如实声明）.** 全部 offset-0 表按 u32(T+4n) 分类：落在下一个 COL 上 719 张、为 0 值 186 张、指向 .data 4 张、其余 102 张是非指针的 .text 指令流片段。最后这 102 张说明"从 T 起连续落在 .text"这一槽数口径在少数类上会把表尾与代码混读（如 ShapeButtonClass 的 35 槽、DropPodLocomotionClass 的 0 槽），这些类不进本轮任何计数。

**I · 位移普查与 27 槽分项不是同一口径.** insn.tsv 全表 `call/jmp dword ptr [reg(+disp)]` 共 **18937** 条、**341** 个 disp 组；其中恰对应虚表槽位的 27 个 disp（0x00..0x68，步长 4）合计 **11359** 条，非槽位 **7578** 条。27 槽分项：0x00 819、0x04 659、0x08 1714、0x0c 1527、0x10 1328、0x14 274、0x18 367、0x1c 142、0x20 358、0x24 205、0x28 140、0x2c 1114、0x30 146、0x34 201、0x38 125、0x3c 119、0x40 233、0x44 133、0x48 931、0x4c 123、0x50 37、0x54 83、0x58 80、0x5c 166、0x60 235、0x64 49、0x68 51。**解析陷阱**：capstone 对 <=9 的位移输出十进制（[eax + 8]）、对 >=0x0a 输出十六进制（[eax + 0xc]）；只匹配 0x 前缀会让 disp 4/8 全记零、27 槽合计少 809。此条已作为口径写死，后续轮次不得再用"只统计 0x 前缀"的写法。

**J · MIX 家族收口（承 R290 的 0x530000）.** 0x5301a0 = 扩展版 MIX 登记器：0x5301c4 push 0x82668c "EXPANDMD%02d.MIX" 循环登记进 0x884d90（0x530249 / 0x530253），随后六组单例入库：RA2MD.MIX(0x82667c)→0x884df8、RA2.MIX(0x826674)→0x884dfc、CACHEMD.MIX(0x82665c)→0x884e48、CACHE.MIX(0x826650)→0x884e4c、LOCALMD.MIX(0x826644)→0x884e50、LOCAL.MIX(0x826638)→0x884e54，每全局两条写（建表 + 兜底）。**0x5304a0 不是函数入口**：0x53049f 处字节 8d 4c 24 10 是 lea ecx,[esp+0x10] 的中间，指令起始在 0x53049f 之前；真实后继函数是 **0x530460**（81 ec 98 01 00 00 = sub esp,0x198）= 主游戏 MIX 批量装载器（CONQMD / GENERMD / GENERIC / ISOGENMD / ISOGEN / CONQUER / CAMEOMD / CAMEO / MAPS%02d / MULTIMD / THEMEMD / MOVMD%02d 分段落全局）。0x5b3c20 构造 MixFileClass：对象 0x28 字节、vptr 0x7edf50（RTTI .?AVMixFileClass@@、COL 0x7edf4c），字段 +0x00 vptr / +0x04、+0x08 链表指针（挂 0xabeff0，该根全 .text 5 处引用：0x5b3ae2 / 0x5b3b91 / 0x5b3ba3 / 0x5b3bb2 / 0x5b3de2）/ +0x0c 文件名字符串 / +0x10,+0x11,+0x12 标志字节 / +0x14,+0x18 头字段 / +0x1c 子表 / +0x20 指针 / +0x24 计数。0x7d5408 = strlen(0x7d15a0) → malloc(0x7c9430, len+1) → strcpy 类(0x7d4bf0)：返回**堆拷贝字符串指针**，NULL 入参返回 NULL；全文件 call 35 处、jmp 0 处，首个用途 0x5b3c95 的返回值在 0x5b3c9d 写入 [esi+0xc]（即 MixFileClass 文件名）⇒ 上一轮"0x7d5408 返回值语义"一项收口。

**K · 复算与控制.** _r278/m22_final.py 45 项 PASS / 0 FAIL、_r278/m17_gate.py 83 项 PASS / 0 FAIL、_r278/m23_recalc_audit.py 8 项 PASS、_r278/m18_mixrecalc.py 39 项 PASS（对执行卡 F 逐条独立复算）。正控：四 COL 的 u32(T-4) 等式、两处物理上界 0x7fb260 / 0x7fb160、两串 CHD mdisp、视图 4 六槽三处相同、13 类视图 8/12 常量、三条死存储区间零 call、18937 与 11359、七个 MIX 串值与其 push 点、call 0x7d5408 == 35。反控：0x7fb1b4 非 COL（是 0x7fb1a8 的 pTD 字段本体）、0x7e1f20 非合法 COL、0x7e4a94 == 0（CC 无物理边界）、0x5304a0 非指令起点、0x410580 与 0x4c9150 语义不同（只清 AL vs 清 EAX）。

**L · 跨家族审计与自抓缺陷.** 审计 #1022（deepseek，8 轮 / 229 s）P1..P9 全 CONFIRMED，三条收窄经复算采纳：① 0x6e8000 是派生构造器而非 AbstractClass 同级构造器；② 18937 与 11359 是不同口径，不可互相印证；③ 视图 4 的"6 槽"只对本族成立（全镜像视图 4 槽数集合为 {0,5,6,50}）。主会话自抓 4 条：① COL 的 offset 读成属性自身 +4（应 u32(u32(c)+4)），致 offset-0 终止词普查首版全空；② BCD 字段偏移整体错位（mdisp 应 +8 非 +0xc），九个 mdisp 全读成 0xffffffff；③ 24 族首版报 25 后复算得 26，查明是"恰四 offset"与"超集"两口径混用；④ 位移普查只匹配 0x 前缀，漏掉 capstone 的十进制小位移（disp 4/8 记零、合计少 809）。

**M · 未取得.** ① 27 / 24 槽各槽的业务命名（本轮只给计数与上界）；② mdisp 8/12 两接口运行期是否被调用（静态命中 0，需动态或另有间接形态）；③ 0x530460 内各 MIX 段落的先后依赖与失败回退；④ MixFileClass +0x1c 子表元素类型与 +0x14/+0x18 头字段含义；⑤ 102 张"表尾落入 .text"的表（ShapeButtonClass / DropPodLocomotionClass 等）是否真是表，需另立判据。
"""

BRD = """## R291（2026-12-02 · R278 轮）· gamemd.exe 类元数据四段式判据闭环（988 TD / 1214 COL / 1275 候选表）+ AbstractTypeClass 27/6/1/1 与 AbstractClass 24/6/1/1 双族槽数定案（均带物理上界）+ 13/25 两个同构族 + INotice 两接口 vptr 死存储 + 位移普查 18937（27 槽分项 11359）+ MIX 家族 0x5301a0 / 0x530460 定性
- 开局问题：视图 0 槽数能否被物理字节钉死而非口径截断。判据：u32(T+4n) 是否为合法 COL。
- 主结果 1：判据体系 pTD 魔数 0x7f9594 / BCD {+4 名长,+8 mdisp,+0xc pdisp,+0x10 vdisp} / CHD {+8 n,+0xc BCA} / COL {+4 offset,+0xc pTD,+0x10 pCHD} / vtable 判据 u32(T-4)==COL。全镜像 TD 988、COL 1214、类名 954、候选表 1275。假阳性 0x7fb1b4 是 COL 0x7fb1a8 的 pTD 字段本体，须用 pCHD 合法性排除。
- 主结果 2：AbstractTypeClass 四 COL 0x7fb210/0x7fb1a8/0x7fb190/0x7fb178 offset 0/4/8/12，vtable 0x7e2000 n=27、0x7e1fe4 n=6、0x7e1fdc n=1(0x410580)、0x7e1fd4 n=1(0x410590)。27 为物理上界：0x7e206c = 0x7fb260 = BSurface COL(off 0)，0x7e2070 = 0x411650 = BSurface view0 slot0。
- 主结果 3：AbstractClass 四 COL 0x7fb118/0x7fb008/0x7faff0/0x7fafd8，vtable 0x7e1f50 n=24、0x7e1f34 n=6、0x7e1f2c n=1、0x7e1f24 n=1；24 为物理上界：0x7e1fb0 = 0x7fb160 = INoticeSource COL(off 0)。CampaignClass 0x7e4a28 n=27 但 0x7e4a94 = 0x0 ⇒ 无物理边界，仅靠 13 类同构族支撑。
- 主结果 4：CHD ATC 0x7fb200 n=9 mdisp 0,0,0,0,0,4,4,8,12；AC 0x7fb108 n=8 mdisp 0,0,0,0,4,4,8,12（共享同一批 BCD，AC 少 ATC 首条）。
- 主结果 5：接口表与视图表分离。INoticeSink 自有 0x7e1fbc、INoticeSource 自有 0x7e1fb4，slot0 均 0x4c9150（33 c0 c3）；对象 +8/+0xc 实挂 0x7e1f2c / 0x7e1f24（slot0 = 0x410580 32 c0 c2 08 00 / 0x410590 c2 04 00）。lea reg,[reg+8] 与 lea reg,[reg+0xc] 后接 call [reg] 的调用形全镜像命中 0 ⇒ mdisp 8/12 静态无消费者。
- 主结果 6：死存储三处。0x410170（0x410174/0x41017b 写 INotice 两表 → 0x4101a5/0x4101ac 覆盖）、0x4101c0（0x4101c2/0x4101c9 → 0x4101dd/0x4101e4）、0x6e8000（0x6e8008/0x6e800f → 0x6e804c/0x6e8053），三窗口 call/jmp 计数 0；0x6e8000 末端 0x6e807e..0x6e8092 再覆盖为 TaskForceClass 四表 0x7f4680/0x7f4664/0x7f465c/0x7f4654 ⇒ 派生构造器内联基类构造。
- 主结果 7：同构族计数。恰 (0,27)(4,6)(8,1)(12,1) 13 类；恰 (0,24)(4,6)(8,1)(12,1) 25 类；放宽为含四 offset 的超集则 26（多 HouseClass，另有 36/40/44）。视图 4 六槽 0x4105e0/0x4105f0/0x410600/0x410210/0x410220/0x410230 在 ATC/CC/AC 全同，13 类里仅 HouseTypeClass 换前三为 0x5139e0/0x5139f0/0x513a00。视图 8/12 slot0 在 13 类恒为 0x410580/0x410590。
- 主结果 8：全 offset-0 表终止词普查：落在下一 COL 719、为 0 值 186、指向 .data 4、其余 102 是 .text 指令流片段（口径边界，这些类不进计数）。
- 主结果 9：位移普查 18937 条 / 341 组；27 个槽位 disp 合计 11359（0x00 819、0x04 659、0x08 1714、0x0c 1527、0x10 1328、0x14 274、0x18 367、0x1c 142、0x20 358、0x24 205、0x28 140、0x2c 1114、0x30 146、0x34 201、0x38 125、0x3c 119、0x40 233、0x44 133、0x48 931、0x4c 123、0x50 37、0x54 83、0x58 80、0x5c 166、0x60 235、0x64 49、0x68 51），非槽位 7578。capstone 对 <=9 位移打十进制，只匹配 0x 前缀会漏 809。
- 主结果 10：MIX 家族。0x5301a0 = EXPANDMD%02d.MIX(0x82668c) 循环登记 0x884d90 + 六单例 RA2MD.MIX(0x82667c)→0x884df8、RA2.MIX(0x826674)→0x884dfc、CACHEMD.MIX(0x82665c)→0x884e48、CACHE.MIX(0x826650)→0x884e4c、LOCALMD.MIX(0x826644)→0x884e50、LOCAL.MIX(0x826638)→0x884e54；0x5304a0 非入口（0x53049f 为 lea ecx,[esp+0x10] 中间字节），真实后继 0x530460（sub esp,0x198）= 主游戏 MIX 批量装载器。0x7d5408 = strlen→malloc→strcpy，返回堆拷贝串指针，call 35 / jmp 0，首个用途 0x5b3c9d 写 [esi+0xc]。
- 复算：_r278/m22_final.py 45/0、m17_gate.py 83/0、m23_recalc_audit.py 8/0、m18_mixrecalc.py 39/0 全 PASS。跨家族审计 #1022（deepseek，8 轮/229 s）P1..P9 全 CONFIRMED，三条收窄（0x6e8000 派生身份 / 18937 与 11359 不同口径 / 视图 4 六槽只对本族）经复算采纳。
- 自抓缺陷 4 条：COL offset 读成属性自身 +4；BCD 字段偏移整体错位（mdisp 应 +8）；24 族两口径混用（25 vs 26）；位移普查漏十进制小位移（合计少 809）。
- 子代理：#1020 hy4flash-free/exec（R278-E-VTCENSUS，80 轮配额，13 轮/227 s，COL 1214 / 13 类 / 6 条正反控全 PASS）；#1021 hy4flash-free/exec（R278-F-MIXFAM，80 轮配额，19 轮/290 s，交付 0x5301a0 与 0x530460 定性与 MixFileClass 字段表）；#1022 deepseek-v4.1-flash/audit（R278-G-AUDIT，50 轮配额，8 轮/229 s，P1..P9 全 CONFIRMED + 3 条收窄）。并发峰值 3 <= MAX_SUBAGENTS=3，无 OVERTIME。
- 门禁现态：本轮未改动 check_disc 判据逻辑，仅按 C16b 上限显式重钉新节下限并更新 C16_FLOORS_SHA256；五项 CR 不变量写入后复测在位；看板加本节后仍 <= 300 行。
- 未取得：① 27/24 槽各槽业务命名；② mdisp 8/12 运行期是否被调用（静态命中 0）；③ 0x530460 内各 MIX 段落先后依赖与失败回退；④ MixFileClass +0x1c 子表元素类型与 +0x14/+0x18 头字段含义；⑤ 102 张表尾落入 .text 的表是否真是表。
- 下轮待办：R292 继续 gamemd.exe 静态本体取证：(1)【最高】把 27 槽与 24 槽逐槽命名（用每个 slot 的实现函数行为 + 调用位移分布交叉定名），优先 slot 0x2c / 0x48 / 0x0c 三个高频槽；(2) 0x530460 内 MIX 段落顺序与失败回退，配合 0x5301a0 的六单例给出装载优先级；(3) MixFileClass +0x1c 子表与 0x5b3c20 内头部解析（+0x14/+0x18）的元素语义；(4) 次优先门禁：C11 十二个永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变。
"""

def append(path,text,exp_cr):
    b=open(path,'rb').read()
    cr0=b.count(b'\r'); lf0=b.count(b'\n'); sz0=len(b)
    sha0=hashlib.sha256(b).hexdigest()
    add=text.encode('utf-8')
    assert b'\r' not in add, 'CR LF safety'
    newb=b+add
    with open(path,'wb') as f: f.write(newb)
    cr1=newb.count(b'\r'); lf1=newb.count(b'\n')
    assert cr1==exp_cr, ('CR drift',path,cr1,exp_cr)
    h=hashlib.sha256(newb).hexdigest()
    back=open(path,'rb').read()
    assert back==newb and hashlib.sha256(back).hexdigest()==h
    print('APPEND',os.path.basename(path),'bytes %d->%d'%(sz0,len(newb)),'LF %d->%d'%(lf0,lf1),'CR',cr1,'sha',sha0[:12],'->',h[:12])
    return len(newb), cr1

if __name__=='__main__':
    append(FILES['R14'],R14,1081)
    append(FILES['LED'],LED,337)
    append(FILES['LOCK'],LOCK,137)
    append(FILES['BRD'],BRD,0)
    print('board lines',open(FILES['BRD'],'rb').read().count(b'\n'))
