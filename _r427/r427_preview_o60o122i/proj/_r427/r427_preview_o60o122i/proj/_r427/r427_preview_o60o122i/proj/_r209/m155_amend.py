# -*- coding: utf-8 -*-
"""R209-s15 m155：把四件套里「槽总数口径未定」修订为定稿 14299（物理边界等式判据）
替换 4 处断言文本 + 补充 m153/m154 判据与反控数字，CR 全部保持不变。
"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
F=[(ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',1081),
   (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
   (ROOT+'/lead/LEAD_LOCK',137),
   (ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',0)]
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))

NEW_R14 = """**8. 1214 张表的槽总数定稿 = 14299（物理边界等式判据，推翻本段中途的「口径未定」）.** 唯一槽函数集合 **6692** 与槽总数 **14299** 是两个不同的量（前者去重、后者按表计）。定稿判据与「模板一致性」正交：把 vtable 按 `vt` 位置升序，若某表槽区终点 `E` 与下一表 `vt` 位置 `N` 满足 `N-E == 4`，则 `E` 处 dword 必须等于 `dw(N-4)` 且该值 ∈ COL 集合（即下一表 vptr 之前的 COL 指针）。**979 对全部成立（979/979）**。反向排除：`gap > 4` 的 **234 对**中，若强行把本表延伸到 `N-4` 则要求区间内 dword 全为 0，实测 **0/234** 成立 ⇒ 槽区不可延伸进 gap。`gap` 恒为 4 的倍数且最小为 4（无 0 gap，槽区不重叠）；`gap == 4` 的 **979 对**是绝对相邻、`gap == 16` 的 **95 对**在 `N-4` 处恒为下张表 COL 指针（95/95）。`gap` 内出现的 **127 个**「落在 `.text` 段内的值」中 **102 个**是 ASCII 拼接（`0x540054` = `T\\0T`、`0x747265` = `ert`），另 **25 个**非 ASCII（来源未定，不臆断为函数指针）。`.rdata` 中指向 `.text` 的 dword 总量 **14966**，减槽区 **14299** 余 **667**。
"""
NEW_GOAL = """6. **槽总数定稿 14299（物理边界等式判据）.** 唯一槽函数 **6692**（去重）与槽总数 **14299**（按表计）是两个量。判据：按 `vt` 位置升序，`gap == 4` 的对要求本表槽区终点 dword == 下一表 COL 指针 ⇒ **979/979 成立**；`gap > 4` 的 **234 对**强行延伸进 gap 需区间全 0 ⇒ **0/234** 成立，故槽区既未切早也未切晚。`gap` 最小为 4（无重叠）、`gap == 16` 的 95 对在 `N-4` 处恒为 COL 指针（95/95）。`.rdata` 指向 `.text` 的 dword **14966** − 槽区 **14299** = 余 **667**。
"""
NEW_LOCK = """**QZU6. 槽总数定稿 14299（推翻本段中途「口径未定」）.** 唯一槽函数 **6692**（去重）≠ 槽总数 **14299**（按表计）。判据：`vt` 升序后
`gap == 4` 的对要求本表槽区终点 dword == 下一表 COL 指针 ⇒ **979/979**；`gap > 4` 的 **234 对**若把槽区延伸进 gap 需区间全 0 ⇒ **0/234**；
`gap` 最小 4（无重叠）；`gap == 16` 的 **95 对**在 `N-4` 处恒为 COL 指针（95/95）。`.rdata` 指向 `.text` 的 dword **14966** − **14299** = 余 **667**。
"""
NEW_BOARD = """**槽总数定稿 1 条（推翻本段中途「口径未定」）.** 唯一槽函数 **6692**（去重）与槽总数 **14299**（按表计）是两个量。判据与「模板一致性」正交：`vt` 位置升序后，`gap == 4` 的对要求本表槽区终点 dword == 下一表 COL 指针 ⇒ **979/979 成立**；`gap > 4` 的 **234 对**若把槽区延伸进 gap 需区间内全 0 ⇒ **0/234 成立**（槽区既未切早也未切晚）；`gap` 最小 **4**（无重叠），`gap == 16` 的 **95 对**在 `N-4` 处恒为 COL 指针（**95/95**）。`.rdata` 指向 `.text` 的 dword **14966** − 槽区 **14299** = 余 **667**；`gap` 内 127 个「text 段值」中 102 个是 ASCII 拼接、25 个非 ASCII（来源未定，不臆断）。
"""
EDITS=[
 (F[0][0],1081,'**8. 每表槽数口径未定（不新增数字）.**',NEW_R14,'R14'),
 (F[1][0],337,'6. **槽总数口径申报为未定.**',NEW_GOAL,'GOAL'),
 (F[2][0],137,'**QZU6. 槽总数口径未定.**',NEW_LOCK,'LOCK'),
 (F[3][0],0,'**口径申报未定 1 条.**',NEW_BOARD,'BOARD'),
]
def replace_para(s,marker,newtext):
    """从 marker 起，替换到该段的空行为止（含段尾换行）"""
    i=s.find(marker)
    if i<0: return None,0
    j=s.find('\n\n',i)
    if j<0: j=len(s)
    return s[:i]+newtext.rstrip('\n')+s[j:],1
for p,cr,marker,newtext,tag in EDITS:
    b=open(p,'rb').read()
    ck('PRE %s CR==%d'%(tag,cr),b.count(b'\r')==cr,'cr=%d'%b.count(b'\r'))
    s=b.decode('utf-8')
    s2,n=replace_para(s,marker,newtext)
    ck('FIND %s 命中锚点'%tag,n==1,marker)
    if n!=1: continue
    dst=BASE+'/SUPERSEDED.slots_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    ck('BK %s 独占备份'%tag,os.path.exists(dst))
    nb=s2.encode('utf-8')
    ck('POST %s CR 保持 %d'%(tag,cr),nb.count(b'\r')==cr,'cr=%d'%nb.count(b'\r'))
    open(p,'wb').write(nb)
    rb=open(p,'rb').read().decode('utf-8')
    ck('READ %s 新文本已入、旧文本已去'%tag,newtext.split('**')[1] in rb and marker not in rb)
    ck('READ %s CR 回读==%d'%(tag,cr),rb.count('\r')==cr,'cr=%d'%rb.count('\r'))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('sizes:',{os.path.basename(p):os.path.getsize(p) for p,_ in F})
