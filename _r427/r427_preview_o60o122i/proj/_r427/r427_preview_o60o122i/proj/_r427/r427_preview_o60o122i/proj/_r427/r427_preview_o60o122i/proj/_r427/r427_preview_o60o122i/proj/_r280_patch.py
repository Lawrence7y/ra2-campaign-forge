# -*- coding: utf-8 -*-
"""R280: 生成 V642 —— 只在 F58 列2 末尾追加 R280 十条，列4 追加 _r280 证据路径。
写入纪律：先 wx 建备份到 R17_LEAD_BASELINE，断言旧 sha 与字节数，一次性写，回读校验。"""
import os,csv,io,hashlib,sys
BASE='lead/next_re_20261117_r14/'
OLD=BASE+'R17_R131_FACTINDEX_V641/FACT_INDEX.tsv'
NEWDIR=BASE+'R17_R131_FACTINDEX_V642'
NEW=NEWDIR+'/FACT_INDEX.tsv'
DRY=('--apply' not in sys.argv)
old=open(OLD,'rb').read()
print('old sha',hashlib.sha256(old).hexdigest()[:16],'bytes',len(old))
assert hashlib.sha256(old).hexdigest()=='f553dc6721334a4211ef9c1a802cc36fb5039189a4b8486f1190b8d8f8838eca', 'CUR sha mismatch'
print('old CR count',old.count(b'\r'))
txt=old.decode('utf-8')
rows=list(csv.reader(io.StringIO(txt),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
assert len(rows)==63 and all(len(r)==5 for r in rows), (len(rows),[len(r) for r in rows])
f58=[r for r in rows if r[0]=='F58'][0]
A=('⑪ **R280 · 视图偏移律闭合（mdisp 三定律，全镜像可失败判据）**：'
 '(1) **律 T（thunk 目标律）**：类 C 中 mdisp=M 的视图槽 i 若是 this 调整 thunk（入口 81 6c 24 04 imm32 / 83 6c 24 04 imm8 等，紧随 e9 rel32），'
 '立即数 a，则其 jmp 目标 **恒等于** 类 C 中 mdisp==M-a 那张视图的同槽 i 指针。全镜像 305 条 thunk **305/305 成立、0 违例**（R279 的 303/305 是只在「目标视图 mdisp==0」子集上表述的特例）；'
 '反控 M+a 视图 0 命中、M-a 视图槽 i+1 命中 0、随机其他视图命中 0；thunk 槽号直方图 {0:101, 1:101, 2:101, 3:1, 4:1}，'
 '次视图非 thunk 槽与主表同槽相等率 **0/1013**。R279 记的两条 HouseClass(mdisp=40) 违例按律 T 完全满足（a=4 ⇒ 目标为 HouseClass mdisp=36 视图 0x7ea834 槽 3/4 = 0x4f6e60/0x4f6950），'
 '即「两条违例」是子集表述的产物，非真实例外。'
 '(2) **律 S（符号视图选择律）**：symbols.json 的 **vtable_va = 该类全部视图（COL+4）中槽数最大者，并列取地址最小**（954/954，0 反例；'
 '「mdisp==0 视图」假设 942/954、12 反例，全为 Locomotion 家族：symbols.vt 落 mdisp=4 的 50 槽视图而 mdisp=0 视图只有 10 槽）；'
 '**col_va = 该类全部 COL 中地址最小者**（954/954，0 反例；「mdisp==0 的 COL」假设仅 860/954）。两律不兼容，故 88 个多视图类出现 col_va != dw(vtable_va-4)，'
 '全部为该类名下同 td 同 CHD 的另一张 COL（td 类名 100% 相符），非数据错误、非口径错误，是两条独立选择律的交点。'
 '(3) **律 C（RTTI 结构律）**：COL(sig=0, mdisp, cdOffset, pTD, pCHD)/CHD(sig=0, attr, numBaseClasses, pBCDArray)/BCD(td, numContainedBases, mdisp, pdisp, vdisp)；'
 '954 个 CHD 与 954 个 td **一一对应**（0 反例，BCD[0].td == COL.td 954/954）；COL mdisp 集合 ⊆ BCD mdisp 集合 **954/954 成立、0 违例**（随机换组反控基线 867.06/954）。'
 'AircraftClass 实例：CHD 0x7fb4b0 18 项基类，BCD mdisp 集合 {0,4,8,12,240,248,1728}，COL mdisp 集合 {0,4,8,12,1728} ⊂ BCD；'
 '其中 BCD16 IFlyControl mdisp=1728、BCD17 IUnknown mdisp=1728 是同一子对象的两条基类记录。'
 '(4) **D 型接口视图的字节级解释**：mdisp=8 的单槽视图 **78 张中 75 张**槽 0 = 0x410580（`32 c0 c2 08 00` = xor al,al; ret 8），其余 3 张自实现（AircraftClass 0x7e2280→0x41bc30、InfantryClass 0x7eb034→0x522a60、UnitClass 0x7f5c4c→0x746100）；'
 'mdisp=12 的单槽视图 **78/78** 槽 0 = 0x410590（`c2 04 00` = ret 4）；mdisp=21784 的三张（MouseClass 0x7e195c / TabClass 0x7edfac / ScrollClass 0x7f108c）**三槽同目标 0x6d1770**（`8b 44 24 04 3d c7 11 00 00`），'
 '即**全镜像共用同一实现**。这解释了 R279 的「159 张槽内无 thunk」：mdisp≠0 不等于需要 this 调整，只有声明了独立非空接口的视图才生成 thunk；'
 'D 型视图的入口 this 由调用点在接口指针上就地给出，被调函数体直接使用。'
 '(5) **视图独占虚函数普查**：全镜像 1214 张虚表 **14044 槽**、**6692 个不同目标**；只在非零偏移视图里出现的目标 **347 个**'
 '（mdisp 多重集 {4:1072, 8:78, 12:78, 24:48, 36:15, 40:9, 44:5, 1728:9, 21784:3}，按出现次数计）；'
 '跨 CHD 共享目标 1333 个（继承复用的直接计数），跨 CHD 共享最多的是 FootClass 327 / TechnoClass 297 / AircraftClass 284 槽。'
 '(6) **-mdisp 自调整律的否证（R280 的负结果）**：对 278 个「(次视图非 thunk 目标, mdisp)」对检验「函数体含位移 == -mdisp」，'
 '只 35 命中（mdisp=1728 的 6 对中 3 命中；mdisp=4 的 218 对中仅 24 命中），反控「位移 == -随机他表 mdisp」0/278。'
 '**结论：不存在「所有次视图函数都靠 -mdisp 回到完整对象」的普适律**；AircraftClass 1728 视图 6 个真函数中 3 个有 -1728/-1448（0x41b6a0、0x41b760、0x41b7f0），'
 '另 3 个（0x41b7d0、0x41b840、0x41b860）只用 [+4]/[+0x12] 等子对象相对正位移 ⇒ 视图函数按自身需要访问字段，无统一重定位约定。'
 '(7) **1728 视图 6 真函数与主表 341 槽的关系：独立实现**（R279 待办①闭合）。判据三路：起址命中主表 0/6；'
 '完整函数体（长度+全部字节）与 341 槽目标精确匹配 0/6；首 16 字节前缀匹配 0/6。反控：主表槽 3..8 的 6 个目标地址用同一「是否在主表」脚本判据得 6/6 命中（判据非恒真，'
 '且对「槽目标+1」得 0/20）。函数体反汇编（capstone 与 i686-w64-mingw32-objdump 双工具逐指令一致）：'
 '0x41b6a0 长 177 B / 59 条，含 9 处字段访问（接口相对 +4→完整 +0x6c4、-1448→+0x118、-1728→+0、经 [ebx+4] 二级解引用的 +0xdfc 等）、'
 '2 处间接虚调用（[esi] 主表槽 97 → 0x5b3040；[edi] 槽 81 → 0x417bd0）；0x41b760 长 87 B；0x41b7d0 长 23 B（返回 [this-1448] != 0）；'
 '0x41b7f0 长 31 B（对完整对象槽 254 → 0x70e140 的间接调用）；0x41b840 长 23 B（返回 [this+4] 指向对象的 byte[+0xe0e] != 0）；'
 '0x41b860 长 12 B（返回 byte[this+0x12]）。反控「入口 this 假设改为 [esp+8]」使 6 个函数的可解释字段数 9/3/1/2/1/1 全降为 0。'
 '(8) **工具纪律补两条**：① capstone 3.x/4.x 的常量在 `capstone.x86` 命名空间下也必须显式 import（`from capstone import *` 不含 X86_OP_MEM），'
 '否则抛 NameError 而分数为 0；② 污点分析若把「mov reg,[对象+disp]」加载出的值继续当对象基址，会把二级指针的字段误标成完整对象偏移（本轮首版即如此，'
 '反控改为 FOREIGN 标记后 0x41b6a0 的 15 条访问收敛为 9 条）。')
E=('; _r280/seed.txt; _r280/rtti2.txt; _r280/bcd.txt; _r280/law2.txt; _r280/iface.txt; '
   '_r280/unify.txt; _r280/symcol.txt; _r280/symcol2.txt; _r280/mincol.txt; _r280/rule.txt; _r280/views8.txt; '
   '_r280/stub.txt; _r280/census.txt; _r280/verifyA.txt; _r280/verifyA2.txt; _r280/objdump.txt; _r280/negdisp.txt; '
   '_r280/fields.txt; _r280/cardA.txt; _r280/cardB.txt; _r280/cardA.py; _r280/cardB.py')
assert '\t' not in A and '\t' not in E
f58[1]=f58[1]+A
f58[3]=f58[3]+E
buf=io.StringIO()
w=csv.writer(buf,delimiter='\t',quoting=csv.QUOTE_MINIMAL,lineterminator='\n')
w.writerows(rows)
new=buf.getvalue().encode('utf-8')
print('new bytes',len(new),'CR',new.count(b'\r'),'sha',hashlib.sha256(new).hexdigest())
print('rows',len(rows),'cols ok',all(len(r)==5 for r in rows))
if DRY:
    print('[dry-run] not written'); sys.exit(0)
os.makedirs(NEWDIR,exist_ok=True)
if os.path.exists(NEW):
    if '--rewrite' not in sys.argv: print('EXISTS'); sys.exit(2)
    cur=open(NEW,'rb').read()
    import time
    bk=BASE+'R17_LEAD_BASELINE/FACT_INDEX_V642.before_r280_rewrite_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
    open(bk,'wb').write(cur); print('backup of my own unpublished V642 ->',bk,hashlib.sha256(cur).hexdigest()[:16])
open(NEW,'wb').write(new)
back=open(NEW,'rb').read()
assert back==new
print('WROTE',NEW,hashlib.sha256(back).hexdigest())
# D7 预演：用 facts_floors 的 norm/strip_note 口径统计
import importlib.util,sys as _s
_spec=importlib.util.spec_from_file_location('ff','_r160/facts_floors.py')
m=importlib.util.module_from_spec(_spec)
_s.argv=['ff','--ignore-pin']
try:
    _spec.loader.exec_module(m)
except SystemExit:
    pass
def norm(x): return x.strip()
rows2=list(csv.reader(io.StringIO(back.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
items=[]
for r in rows2:
    if r[0] not in m.EVID: continue
    cur=[m.norm(m.strip_note(x)) for x in r[3].split(';') if x.strip()]
    items.extend((r[0],p2) for p2 in cur)
uniq=set(p2 for _,p2 in items)
lost=[p2 for _,p2 in items if not m.resolvable(p2)]
from collections import Counter
lc=Counter(lost)
print('NEW ITEMS',len(items),'UNIQ',len(uniq),'LOST_ITEMS',len(lost),'LOST_UNIQ',len(lc))
print('LOST delta new',sorted(set(lc)-set(m.LOST))[:8])
print('LOST delta gone',sorted(set(m.LOST)-set(lc))[:8])
print('LOST same?',dict(lc)==m.LOST)
print('F58 EVID expected list tail:',[m.norm(m.strip_note(x)) for x in back.decode('utf-8').split('\n') if x.startswith('F58\t')][0][:0])

