# -*- coding: utf-8 -*-
"""R279: 升 FACT_INDEX V640 -> V641。F58 列 2 追加 R279 证据组；列 4 追加 evidence_paths。
写入纪律：先独占备份旧版本，断言旧 sha256，一次性写新目录，回读校验。"""
import csv,io,hashlib,os,sys,shutil
TIER='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
OLD=TIER+'/R17_R131_FACTINDEX_V640/FACT_INDEX.tsv'
NEWD=TIER+'/R17_R131_FACTINDEX_V641'
NEW=NEWD+'/FACT_INDEX.tsv'
OLDSHA='5c3fc6886eebfd8ea8b0ec0cab40ef838224537a7ec326e79a7e9422a7c42cac'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
raw=open(OLD,'rb').read()
ck('P0 V640 sha',hashlib.sha256(raw).hexdigest()==OLDSHA,hashlib.sha256(raw).hexdigest()[:16])
ck('P1 CR=0',raw.count(b'\r')==0)
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
ck('P2 63 行 5 列',len(rows)==63 and all(len(r)==5 for r in rows),(len(rows),{len(r) for r in rows}))
i=[k for k,r in enumerate(rows) if r[0]=='F58']
ck('P3 恰一条 F58',len(i)==1,i)
k=i[0]

ADD2=(
 "【R279 追加·RTTI 视图偏移 mdisp 的第二条独立证据线：次视图虚表 this-adjust thunk 立即数 == 视图偏移（条目 305，同类偏移集合 305/305）；"
 "读侧位移 1728 的 8 个 load→call 对全合法且一处为 COM 式接口指针传参；块布局律 979/1214 与链式视图 91/94；"
 "订正 R276 AircraftClass 槽数 341/6/1/1/9；否证 dword[vt-8] 为 offset-to-top】"
 "(1) **否证 dword[vt-8] = offset-to-top**：1214 张虚表的 dword[vt-8] 有 **648 个不同值**，与 COL mdisp 的关系只有 h0==0 6 张、h0==mdisp **1** 张、其余 **1207 张无关**；"
 "典型值 0x3f91df46 是上一张表末尾的浮点常量，0x40b6f0 / 0x4e2d40 / 0x55b880 是上一张表的槽目标 ⇒ 该位置内容由块布局律解释，**不得当对象偏移用**。"
 "(2) **接收侧位移谱（辅证）**：满覆盖 64KB 分块 skipdata+detail 扫描得指令 **1392706** 条；间接调用 call/jmp [reg+disp] **18944** 站点（disp==0 824 / disp!=0 18120 / 负 2，绝对地址形 4600）；"
 "**343 个位移桶 343/343 均为 4 的倍数**。mdisp 集合命中 **6550/18944 = 34.58%**；同桶数随机对照（200 次抽 8 桶）min/median/max = **19/265/2917**，观测 6550 超 max 的 2.2 倍 ⇒ 富集为真但口径不干净（{4,8,12} 本就是最高频字段偏移），只作方向一致的辅证。"
 "(3) **定点：位移 1728 的读侧 8 个 load→call 对全合法**：1728 / 21784 是只有 RTTI 才会产生的大位移；disp=1728 的 mov r,[base+1728] **234** 站点（2657 桶中排第 **54**），紧跟同寄存器间接调用 **8** 对，disp=21784 读侧 **0** 站点。"
 "8 对（另一独立字节解码器复核 disp 8/8 一致）：0x4177ba→0x4177c7 disp8=12 槽3→0x41b6a0；0x4180e0→0x4180ed disp8=24 槽6→0x41b7f0；0x4182bf→0x4182cc 同；0x418657→0x418664 同；0x41868e→0x41869b 同；0x4197dd→0x4197ea 同；0x41aa30→0x41aa3d disp8=28 槽7→0x41b840；0x4d019e→0x4d01ab disp8=32 槽8→0x41b860。"
 "8/8 槽号落 [0,9)、槽目标落 .text。0x4d019e 字节 **8b 8e c0 06 00 00 8d 86 c0 06 00 00 50 ff 51 20** = 取 [esi+1728] 的 vptr 同时 push lea [esi+1728]，**标准 COM 式「接口指针 = 子对象地址」**。"
 "反控（同频次非 mdisp 桶）：disp 0（30524 站点/16770 对）in-range 32.8%、disp 16（8673/54）61.1%、disp 20（6023/51）88.2%、disp 28（3934/32）90.6%、disp 32（3642/21）100%（仅 4 个不同调用位移）⇒ 该份额判据对高频小位移易满足，只有大位移有分辨力。"
 "(4) **主证：thunk 立即数 == 视图偏移**。对 1214 张虚表逐槽字节识别 this-adjust thunk 头（81 6c 24 dd imm32 / 83 6c 24 dd imm8 / 81 e9 / 83 e9）："
 "次视图（mdisp!=0，260 张）槽内 thunk 条目 **305**，其中 imm == 该表 mdisp **303 = 99.34%**、imm 属于**同一 td 的视图偏移集合** **305 = 100.00%**；主视图（954 张）槽内 thunk 条目 **0**。"
 "imm 直方图 4:275 / 24:18 / 36:3 / 40:3 / 44:3 / 1728:3。反控：imm 与随机**他类**视图偏移集合比（200 次）min/median/max = **13/25/40**，观测 305。"
 "口径对账：305 条条目只对应 **70** 个不同 thunk 目标（0x4105e0 被 75 个槽引用、0x4105f0/0x410600 各 74，其余 <=6）；子代理卡 R279-B 用 .text 线性扫口径得 **73** 站点（集合内 70、集合外 3 为 CRT 普通栈位移 imm=48 两条 0x7c9ed3/0x7cba8d、imm=7 一条 0x7d520e）⇒ **70 与 70 逐位相同**。"
 "(5) **块布局律：[n 槽][COL 指针][下一张表的槽…]**：对每张虚表 n = 连续 .text dword 长度，在 e=v+4n 处 **979/1214 = 80.64%** 满足「dword[e] 是已知 COL 且下一张虚表恰在 e+4 且其 COL 就是 dword[e]」；"
 "235 张不满足者多为 e 处是浮点常量（0x404e0000 / 0x408c2000 / 0x9999999a）或 0。多视图类 **94** 个（直方图 1:860 / 2:10 / 3:6 / 4:76 / 5:1 / 7:1），其中 **91 = 96.81%** 的视图构成一条链且链上 **mdisp 严格递减、末表 mdisp==0**；"
 "3 个违例只违反递减而链成立（OverlayClass [12,4,8,0] / SmudgeClass [12,4,8,0] / TerrainClass [4,12,8,0]）⇒ 链是结构律，递减是常见但非必然。"
 "(6) **订正 R276 AircraftClass 槽数**：R276/台账 §1373 记「虚函数数 341/9/1/1/6」，按 0x7e22a4/0x7e2288/0x7e2280/0x7e2278/0x7e2250 顺序应为 **341/6/1/1/9**。"
 "实测（runlen 与「遇 COL 也停」两口径同值）：0x7e22a4=341（表尾 0，紧跟浮点 0x408c2000）、0x7e2288=**6**（表尾 COL 0x7fb4c0）、0x7e2280=1（COL 0x7fb358）、0x7e2278=1（COL 0x7fb340）、0x7e2250=**9**（COL 0x7fb328）。"
 "字节直证 0x7e2250：70 c6 41 00 80 c6 41 00 90 c6 41 00 a0 b6 41 00 60 b7 41 00 d0 b7 41 00 f0 b7 41 00 40 b8 41 00 60 b8 41 00 28 b3 7f 00 90 05 41 00 40 b3 7f 00；0x7e2288：40 c6 41 00 50 c6 41 00 60 c6 41 00 10 02 41 00 20 02 41 00 30 02 41 00 c0 b4 7f 00 90 42 41 00。"
 "(7) **1728 视图九槽内容**：槽 0/1/2 = 0x41c670 / 0x41c680 / 0x41c690，头字节均 81 6c 24 04 c0 06 00 00 = **sub dword ptr [esp+4],1728 = mdisp**；"
 "槽 3..8 = 0x41b6a0 / 0x41b760 / 0x41b7d0 / 0x41b7f0 / 0x41b840 / 0x41b860 均为真函数。9 个目标**无一出现在主表 341 槽里**（0/9）；主表 341 槽内 thunk 形态条目 **0**（主视图无 this 调整，自洽）。"
 "(8) **两条 P2 违例的真实语义**：都在 **HouseClass 0x7ea80c**（mdisp=40）槽 3/4，imm=4：0x510ab0 sub [esp+4],4 / 0x510ab5 jmp 0x4f6e60；0x510ac0 sub [esp+4],4 / 0x510ac5 jmp 0x4f6950。"
 "两 jmp 目标**不是**嵌套 thunk（0x4f6e60 = mov eax,[esp+4]; mov eax,[eax+0xc]; ret 4；0x4f6950 = mov ecx,[esp+4]; sub esp,0x40; …）⇒ 链式相加 4+36 的解释不成立；"
 "但 HouseClass 自己有 mdisp=4 的视图 0x7ea884（槽 0..2 正是 imm=4 的三个 thunk）⇒ 正确表述：**thunk 立即数 = 该类某个视图的偏移**，「等于本表 mdisp」在 260 张次视图里成立 303/305，例外是同一子对象被两张视图共享时。"
 "(9) **工具陷阱补两条**：capstone x86 的 **X86_OP_REG=1 / X86_OP_IMM=2 / X86_OP_MEM=3**（用 2 判内存会得 0 站点）；`ff /2`、`ff /4` 的 mod 可为 00/01/10，disp 宽度分别 0/1/4 字节（只认 mod=2 会把 `ff 51 18` 判成无位移）。"
 "(10) **口径提醒**：「下一张表在 e+4」是**地址关系** (e+4) in VTS，不是 dword[e+4] in VTS（COL 指针的值常是 COL 地址），混淆会使 chain 计数假跌到 0。"
)
ADD4=" ; _r279/EVIDENCE.md; _r279/m1_vthdr.py; _r279/m1.txt; _r279/m2_calldisp.py; _r279/m2.txt; _r279/m3_viewptr.py; _r279/m3.txt; _r279/m4_disp1728.py; _r279/m4.txt; _r279/m4_stdout.txt; _r279/m5_view1728.py; _r279/m5.txt; _r279/m7_blocklaw.py; _r279/m7.txt; _r279/m9_chain.py; _r279/m9.txt; _r279/m10_tiewin.py; _r279/m10.txt; _r279/m11_slots.py; _r279/m11.txt; _r279/m12_thunks.py; _r279/m12.txt; _r279/m13_nested.py; _r279/m13.txt; _r279/m14_classset.py; _r279/m14.txt; _r279/m15_reconcile.py; _r279/m15.txt; _r279/b_thunk.txt"
newrows=[list(r) for r in rows]
newrows[k][1]=rows[k][1]+ADD2
newrows[k][3]=rows[k][3]+ADD4
ck('P4 只改 F58 的列 2 与列 4，其余单元格逐字节未动',
   all(newrows[j]==rows[j] for j in range(len(rows)) if j!=k) and
   newrows[k][0]==rows[k][0] and newrows[k][2]==rows[k][2] and newrows[k][4]==rows[k][4])
buf=io.StringIO()
w=csv.writer(buf,delimiter='\t',quoting=csv.QUOTE_MINIMAL,lineterminator='\n')
for r in newrows: w.writerow(r)
out=buf.getvalue().encode('utf-8')
ck('P5 新文件 CR=0',b'\r' not in out)
ck('P6 新文件 63 行 5 列',
   len(list(csv.reader(io.StringIO(out.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL)))==63)
ck('P7 长度增长',len(out)>len(raw),(len(raw),len(out)))
if fails:
    print('[ABORT-before-write]',fails); sys.exit(1)
ck('P8 新目录不存在',not os.path.exists(NEWD))
os.makedirs(NEWD)
open(NEW,'wb').write(out)
r=open(NEW,'rb').read()
ck('P9 回读 == 内存',r==out)
ck('P10 回读 CR=0',r.count(b'\r')==0)
rr=list(csv.reader(io.StringIO(r.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
ck('P11 回读 63x5',len(rr)==63 and all(len(x)==5 for x in rr))
ck('P12 F58 列2 已含 R279 组',"R279 追加" in rr[k][1])
ck('P13 其余 62 行逐单元格相同',all(rr[j]==rows[j] for j in range(len(rows)) if j!=k))
print('NEW V641 sha',hashlib.sha256(r).hexdigest())
print('NEW V641 bytes',len(r),'CR',r.count(b'\r'),'rows',len(rr))
print('FAILS',fails)
sys.exit(1 if fails else 0)
