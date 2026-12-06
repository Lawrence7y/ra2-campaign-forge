# -*- coding: utf-8 -*-
"""R209-s16 m168：COL 数 1209/1214 分歧根因 —— cstr 窗口长度敏感性（正反控）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; dw=P.dw
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
STRUCT=[]   # 结构合格者 (loc, col, td)
for idx,v in enumerate(vals):
    va=RLO+idx*4
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(cd)!='.rdata': continue
    if P.where(td) not in ('.data','.rdata'): continue
    STRUCT.append((va,v,td))
print('结构合格 COL 指针数（与名字无关）= %d'%len(STRUCT))
print('窗口长度 -> 名字以 .?A/.?V/.?U 起头的 COL 数')
for m in (16,24,40,64,80,96,120,128,160,200,256,300,512):
    n=0; nonul=0
    for va,v,td in STRUCT:
        o=P.r2o(td+8)
        e=RAW.find(b'\0',o,o+m)
        if e<0: nonul+=1; continue
        nm=RAW[o:e]
        if nm[:3] in (b'.?A',b'.?V',b'.?U'): n+=1
    print('  m=%-4d named=%-5d (窗口内无 NUL 而丢弃=%-3d)'%(m,n,nonul))
# 锁定 1214 的窗口下，列出 td 指向 .data 的那几条（VA >= 0x812000 需磁盘可读）
best=None
for m in (120,160):
    sel=[(va,v,td) for va,v,td in STRUCT if (lambda o: (lambda e: e>=0 and RAW[o:e][:3] in (b'.?A',b'.?V',b'.?U'))(RAW.find(b'\0',o,o+m)))(P.r2o(td+8))]
    print('m=%d 选中 %d 条'%(m,len(sel)))
    if m==160: best=sel
diff=[x for x in best if x not in [y for y in STRUCT]]
# 320 偏移打印：找出 m=120 丢、m=160 得的那几条
def named(td,m):
    o=P.r2o(td+8); e=RAW.find(b'\0',o,o+m)
    return None if e<0 else RAW[o:e]
lost=[]
for va,v,td in STRUCT:
    a=named(td,120); b=named(td,160)
    if a is None and b is not None and b[:3] in (b'.?A',b'.?V',b'.?U'): lost.append((va,v,td,b))
print('\nm=120 无 NUL 而 m=160 有 NUL 且名字合法的条数 = %d'%len(lost))
for va,v,td,nm in lost:
    o=P.r2o(td+8)
    print('  COLptr@%08x COL=%08x td=%08x where(td)=%s name(first 60 raw)=%s'%(va,v,td,P.where(td),RAW[o:o+60].hex()))
