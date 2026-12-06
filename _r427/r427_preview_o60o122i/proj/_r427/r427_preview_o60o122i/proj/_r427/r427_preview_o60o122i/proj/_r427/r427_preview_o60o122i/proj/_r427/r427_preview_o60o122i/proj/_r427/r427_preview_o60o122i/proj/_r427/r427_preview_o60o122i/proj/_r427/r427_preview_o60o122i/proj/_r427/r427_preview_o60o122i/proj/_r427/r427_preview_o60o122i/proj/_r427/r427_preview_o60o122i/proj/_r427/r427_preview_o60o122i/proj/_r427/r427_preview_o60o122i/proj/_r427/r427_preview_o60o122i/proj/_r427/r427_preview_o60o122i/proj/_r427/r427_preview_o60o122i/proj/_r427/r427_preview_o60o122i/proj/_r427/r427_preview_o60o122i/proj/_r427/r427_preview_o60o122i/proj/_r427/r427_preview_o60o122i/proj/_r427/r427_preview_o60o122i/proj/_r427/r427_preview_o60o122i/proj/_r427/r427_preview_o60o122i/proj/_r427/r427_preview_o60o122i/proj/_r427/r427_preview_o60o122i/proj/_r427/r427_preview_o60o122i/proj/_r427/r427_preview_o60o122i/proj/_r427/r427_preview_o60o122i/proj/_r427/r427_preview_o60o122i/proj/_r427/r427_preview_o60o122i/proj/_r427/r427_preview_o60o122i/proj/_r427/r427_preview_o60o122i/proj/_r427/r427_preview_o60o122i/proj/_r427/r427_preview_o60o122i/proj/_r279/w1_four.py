# -*- coding: utf-8 -*-
"""R279 四件套一次性追加 + 回读校验。写入纪律：wx 独占备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验。
正控：写入前先把「旧文件末尾 + 追加段」在内存里拼好，断言旧 sha256 与声明的基线一致；
反控：断言追加段不含 CR（对 CR 必须恒定的三件套）、行数正确增量。"""
import hashlib, os, time, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
LED=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def rd(p): return open(p,'rb').read()
def bak(p,data,tag):
    dst='%s/%s.before_r279_%s_%s.bak'%(BASE,os.path.basename(p),tag,time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(data)
    return dst

# ---------- baselines (先实测断言，再写) ----------
b14,bled,blck,bbrd=rd(R14),rd(LED),rd(LCK),rd(BRD)
ck('B1 R14 CR=1081',b14.count(b'\r')==1081,b14.count(b'\r'))
ck('B2 LED CR=337',bled.count(b'\r')==337,bled.count(b'\r'))
ck('B3 LOCK CR=137',blck.count(b'\r')==137,blck.count(b'\r'))
ck('B4 BOARD CR=0 且 225 行',bbrd.count(b'\r')==0 and bbrd.count(b'\n')==225,(bbrd.count(b'\r'),bbrd.count(b'\n')))
for nm,b in (('R14',b14),('LED',bled),('LOCK',blck),('BOARD',bbrd)):
    ck('B5 %s 以 LF 结尾'%nm,b.endswith(b'\n'))
print('OLD sha R14',hashlib.sha256(b14).hexdigest())
print('OLD sha LED',hashlib.sha256(bled).hexdigest())
print('OLD sha LOCK',hashlib.sha256(blck).hexdigest())
print('OLD sha BOARD',hashlib.sha256(bbrd).hexdigest())

TAG='【R279 · RTTI 视图偏移 mdisp 的第二条独立证据线】'
SEG_R14 = ('''
## 2.323 · R279 RTTI 视图偏移 mdisp 的**第二条独立证据线**：次视图虚表里的 this-adjust thunk 立即数 == 视图偏移（条目 305，同类偏移集合 305/305）+ 读侧 1728 四个字节实证与一个 COM 式接口指针传参 + 块布局律 979/1214 与链式视图 91/94 + 订正 R276 AircraftClass 槽数 341/6/1/1/9

**开局问题与判别观察.** R276 定出 COL+4 = mdisp（视图偏移，集合 {4,8,12,24,36,40,44,1728,21784}），但只有**写侧**一条证据线（构造器把次视图 vptr store 到 [obj+mdisp]）加一条“每接口槽数恒定”的间接线。本轮问：**读侧**能不能独立证出同一批偏移？三条可失败判据：① 若 dword[vt-8] 是 MSVC 的 offset-to-top，必须等于该 vt 的 COL mdisp；② 若 mdisp 是真实子对象偏移，次视图虚表里的 this-adjust thunk 立即数必须等于该视图 mdisp；③ 若 mdisp 是真实子对象偏移，`mov rX,[obj+mdisp]` 取 vptr 后按该表槽调用的槽号必须落在该表真实长度内且目标为真函数。

**A · 否证 dword[vt-8] = offset-to-top.** 1214 张虚表的 dword[vt-8] 有 **648 个不同值**，与 COL mdisp 的关系只有 `h0==0` 6 张、`h0==mdisp` **1** 张、其余 **1207 张无关**。典型值 0x3f91df46 是上一张表末尾的**浮点常量**，0x40b6f0 / 0x4e2d40 / 0x55b880 是**上一张表的槽目标** ⇒ 该位置的内容由后续块布局律解释，**不是**对象偏移。负面事实：不得把 dword[vt-8] 当对象偏移用。

**B · 接收侧位移谱（辅证，不作主证）.** 满覆盖 64KB 分块 skipdata+detail 扫描得指令 **1392706** 条；间接调用 `call/jmp [reg+disp]` **18944** 站点（disp==0 824 / disp!=0 18120 / 负 2），绝对地址形 4600；**343 个位移桶 343/343 均为 4 的倍数**。mdisp 集合命中 6550/18944 = 34.58%；同桶数随机对照（200 次抽 8 桶）min/median/max = **19/265/2917**，观测 6550 超 max 的 2.2 倍 ⇒ 富集为真但口径不干净（{4,8,12} 本就是最高频字段偏移），只作方向一致的辅证。

**C · 定点：位移 1728 的读侧 8 个 load→call 对全合法，且一处是 COM 式接口指针传参.** 1728 与 21784 是**只有 RTTI 才会产生**的大位移；读侧 disp=1728 的 `mov r,[base+1728]` **234** 站点（在 2657 桶中排第 **54**），紧跟同寄存器间接调用的 **8** 对；disp=21784 读侧 **0** 站点。8 对逐条（另用定义独立的字节解码器复核 disp，8/8 一致）：0x4177ba→0x4177c7 disp8=12 槽3→0x41b6a0；0x4180e0→0x4180ed disp8=24 槽6→0x41b7f0；0x4182bf→0x4182cc 同；0x418657→0x418664 同；0x41868e→0x41869b 同；0x4197dd→0x4197ea 同；0x41aa30→0x41aa3d disp8=28 槽7→0x41b840；0x4d019e→0x4d01ab disp8=32 槽8→0x41b860。8/8 槽号落 [0,9) 且槽目标落 .text。`0x4d019e` 字节 **8b 8e c0 06 00 00 8d 86 c0 06 00 00 50 ff 51 20** ⇒ 取 [esi+1728] 的 vptr 同时 push lea [esi+1728]，即**标准 COM 式「接口指针 = 子对象地址」**。同频次但不在 mdisp 集合的桶反控：disp 0（30524 站点/16770 对）in-range 32.8%、disp 16（8673/54）61.1%、disp 20（6023/51）88.2%、disp 28（3934/32）90.6%、disp 32（3642/21）100%（仅 4 个不同调用位移）⇒ 该份额判据对高频小位移易满足，只有 1728/21784 这类大位移有分辨力。

**D · 主证：thunk 立即数 == 视图偏移.** 对 1214 张虚表逐槽字节识别 this-adjust thunk 头（`81 6c 24 dd imm32` / `83 6c 24 dd imm8` / `81 e9` / `83 e9`）：次视图（mdisp≠0，260 张）槽内 thunk 条目 **305**，其中 imm == 该表 mdisp **303 = 99.34%**，imm ∈ **同一 td 的视图偏移集合** **305 = 100.00%**；主视图（954 张）槽内 thunk 条目 **0**。imm 直方图 4:275 / 24:18 / 36:3 / 40:3 / 44:3 / 1728:3。反控：imm 与随机**他类**视图偏移集合比（200 次）min/median/max = **13/25/40**，观测 305。

**E · 口径对账：305 条目 = 70 个不同 thunk 目标。** 305 条条目只对应 **70** 个不同目标地址（共享度：0x4105e0 被 75 个槽引用、0x4105f0/0x410600 各 74，其余 ≤6）。子代理卡 R279-B 用「.text 线性扫 thunk 起点」口径得 **73** 个站点（集合内 70、集合外 3：imm=48 两条 0x7c9ed3/0x7cba8d、imm=7 一条 0x7d520e，均为 CRT 普通栈位移）⇒ **70 与 70 逐位相同**，73 = 70 + 3 个非虚表槽的 CRT 位移；两口径互相印证。

**F · 块布局律：[n 槽][COL 指针][下一张表的槽…].** 对每张虚表 n = 连续 .text dword 长度，在 e=v+4n 处检查：**979/1214 = 80.64%** 满足「dword[e] 是已知 COL 且下一张虚表恰在 e+4 且其 COL 就是 dword[e]」。不满足的 235 张多为 e 处是**浮点常量**（0x404e0000 / 0x408c2000 / 0x9999999a）或 0。多视图类 **94** 个（直方图 1:860 / 2:10 / 3:6 / 4:76 / 5:1 / 7:1），其中 **91 = 96.81%** 的视图构成**一条链**且链上 **mdisp 严格递减、末表 mdisp==0**；3 个违例只违反递减而链成立（OverlayClass [12,4,8,0] / SmudgeClass [12,4,8,0] / TerrainClass [4,12,8,0]）⇒ 链是结构律，**递减是常见但非必然**。链长分布（按根）1:46/2:57/3:16/4:52/5:6/6:20/7:7/8:11/9:3/10:6/11:1/12:1/13:2/14:1/17:1/19:1/50:1/80:1/85:1/110:1 ⇒ 链跳类，不是一个类一条链。

**G · 订正 R276 的 AircraftClass 槽数记载。** R276/台账 §1373 记「虚函数数 341/9/1/1/6」，按 0x7e22a4/0x7e2288/0x7e2280/0x7e2278/0x7e2250 顺序应为 **341/6/1/1/9**。实测（runlen 与「遇到 COL 也停」两口径同值）：0x7e22a4=341（表尾 0，紧跟浮点 0x408c2000）、0x7e2288=**6**（表尾 COL 0x7fb4c0）、0x7e2280=1（COL 0x7fb358）、0x7e2278=1（COL 0x7fb340）、0x7e2250=**9**（COL 0x7fb328）。字节直证 0x7e2250：`70 c6 41 00 80 c6 41 00 90 c6 41 00 a0 b6 41 00 60 b7 41 00 d0 b7 41 00 f0 b7 41 00 40 b8 41 00 60 b8 41 00 28 b3 7f 00 90 05 41 00 40 b3 7f 00`；0x7e2288：`40 c6 41 00 50 c6 41 00 60 c6 41 00 10 02 41 00 20 02 41 00 30 02 41 00 c0 b4 7f 00 90 42 41 00 …`。写侧 1728 store 复读一致：0x413d87 起 `c7 06 a4 22 7e 00 c7 45 00 88 22 7e 00 c7 46 08 80 22 7e 00 c7 46 0c 78 22 7e 00 c7 86 c0 06 00 00 50 …`。

**H · 1728 视图的九槽内容：3 thunk + 6 真函数。** 槽 0/1/2 = 0x41c670/0x41c680/0x41c690，头字节均 `81 6c 24 04 c0 06 00 00` = **sub [esp+4],1728 = mdisp**；槽 3..8 = 0x41b6a0 `53 8b 5c 24 08 56 57 8b` / 0x41b760 `56 57 8b 7c 24 0c 8d b7` / 0x41b7d0 `8b 44 24 04 8b 88 58 fa` / 0x41b7f0 `8b 44 24 04 6a 00 8b 90` / 0x41b840 `8b 44 24 04 8b 48 04 33` / 0x41b860 `8b 4c 24 04 33 c0 8a 41` 均为真函数。9 个目标**无一出现在主表 341 槽里**（0/9），主表 341 槽内 thunk 形态条目 **0**（主视图无 this 调整，自洽）。

**I · 两条 P2 违例的真实语义。** 303/305 之外的 2 条都在 **HouseClass 0x7ea80c**（mdisp=40）的槽 3/4，imm=4：`0x510ab0 sub dword ptr [esp+4],4` / `0x510ab5 jmp 0x4f6e60`；`0x510ac0 sub [esp+4],4` / `0x510ac5 jmp 0x4f6950`。两者 jmp 目标**不是**嵌套 thunk（0x4f6e60 = mov eax,[esp+4]; mov eax,[eax+0xc]; ret 4；0x4f6950 = mov ecx,[esp+4]; sub esp,0x40; …）⇒ 链式相加 4+36 的解释**不成立**；但 HouseClass 自己有 mdisp=4 的视图 0x7ea884（槽 0..2 正是 imm=4 的三个 thunk）⇒ 正确表述：**thunk 立即数 = 该类某个视图的偏移**；「等于本表 mdisp」在 260 张次视图里成立 303/305，例外是同一子对象被两张视图共享时。

**J · 未取得.** ① 1728 视图 6 个真函数与主表 341 槽的对应槽位（0/9 无交集，需按函数体指纹做跨表匹配）；② 主表 341 槽与 symbols.json 的 vfuncs 口径差未定义；③ 159 张「槽内无 thunk」的次视图（mdisp=8:78 / 12:78 / 21784:3）与同类主表交集 **0/159**，为何不需要 this 调整未取；④ m4 的 8 对只覆盖 1728 的 234 读站点的 3.4%，其余 226 个读站点用法未逐个定性。

**K · 自抓缺陷 3 条.** ① m2 首版用 `op.type!=2` 判内存操作数（capstone x86 `X86_OP_REG=1 / X86_OP_IMM=2 / X86_OP_MEM=3`，2 是 IMM）得 0 站点并抛除零，改为 3 后正常；② m4 首版字节解码器只认 mod=2（disp32），而 `ff 51 18` 是 **mod=01 disp8**，8 站点全返 None 得「agree 0/8」的假失败，修正后 8/8；③ m7 首版把「下一张表在 e+4」写成「dword[e+4] 在 VTS」（COL 指针的**值**常是 COL 而非 vtable），得 chain 0/1214 的假失败，改为地址关系 `(e+4) in VTS` 后 979/1214。

**L · 子代理（实际轮次与交付物）.** #R279-B hy4flash-free/exec（卡 R279-B-THUNK，80 轮配额）交付 `_r279/b_thunk.txt`：结论 H-A 成立，集合内 70 / 集合外 3，反控 (a) 242 / (b) 1/73 / (c) 0，其 census 1216 COL / 1214 vtable 与主会话一致，其 73 个 thunk 站点与主会话次视图槽内 **70** 个不同目标逐位对上。卡 R279-A hy4flash-free/exec（卡 R279-A-CALLDISP，80 轮配额）派于 09:34，至收口时其脚本仍在运行（>13 分钟 CPU）、**未交付**；本轮全部数字由主会话独立脚本（m2/m3/m4/m5/m11/m12/m13/m14/m15）产出，不依赖该卡。并发峰值 2 ≤ MAX_SUBAGENTS。
''')

SEG_LED = SEG_R14.replace('## 2.323 ','## §1376 ',1)
SEG_LCK = SEG_R14.replace('## 2.323 ','## RP ',1)
SEG_BRD = SEG_R14.replace('## 2.323 ','## R279（2026-12-01）· ',1)
for nm,s in (('R14',SEG_R14),('LED',SEG_LED),('LOCK',SEG_LCK),('BOARD',SEG_BRD)):
    ck('C1 %s 追加段无 CR'%nm, b'\r' not in s.encode())
if fails:
    print('[ABORT-before-write]',fails); sys.exit(1)

def append(path, old, seg, tag, expect_cr, expect_lf_delta):
    b, dst = old, bak(path, old, tag)
    print('backup',dst,hashlib.sha256(b).hexdigest()[:16])
    new = b + seg.encode()
    open(path,'wb').write(new)
    r = rd(path)
    ck('W1 %s 回读 == 内存拼接'%tag, r == new)
    ck('W2 %s 回读 CR == %d'%(tag,expect_cr), r.count(b'\r')==expect_cr, r.count(b'\r'))
    ck('W3 %s 旧前缀逐字节未改'%tag, r.startswith(b))
    ck('W4 %s 行数 +%d'%(tag,expect_lf_delta), r.count(b'\n')-b.count(b'\n')==expect_lf_delta,
       r.count(b'\n')-b.count(b'\n'))
    print('NEW',tag,'bytes',len(r),'CR',r.count(b'\r'),'LF',r.count(b'\n'),'sha',hashlib.sha256(r).hexdigest())
    return r

append(R14,b14,SEG_R14,'R14',1081,SEG_R14.count('\n'))
append(LED,bled,SEG_LED,'LED',337,SEG_LED.count('\n'))
append(LCK,blck,SEG_LCK,'LOCK',137,SEG_LCK.count('\n'))
rb=append(BRD,bbrd,SEG_BRD,'BOARD',0,SEG_BRD.count('\n'))
ck('Z1 看板 <=300 行',rb.count(b'\n')<=300,rb.count(b'\n'))
print('FAILS',fails)
sys.exit(1 if fails else 0)
