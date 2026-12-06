# -*- coding: utf-8 -*-
"""R209-s16 m167：COL 计数口径逐项对照（含 m164/m166 差异定位）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; dw=P.dw
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
def cnt(need_td, need_cd, need_name):
    out={}
    for idx,v in enumerate(vals):
        va=RLO+idx*4
        if not (RLO<=v<RHI-24): continue
        td=dw(v+12); cd=dw(v+16)
        if not td or not cd: continue
        tdw=P.where(td); cdw=P.where(cd)
        if need_td and tdw not in ('.data','.rdata'): continue
        if need_cd and cdw!='.rdata': continue
        if need_name:
            nm=P.cstr(td+8,160)
            if not nm or nm[:3] not in (b'.?A',b'.?V',b'.?U'): continue
        out[va]=v
    return out
A=cnt(True,False,False)   # td 限段, cd 不限
B=cnt(False,True,False)   # td 不限, cd 限 .rdata
C=cnt(True,True,False)
D=cnt(True,False,True)
E=cnt(True,True,True)
F=cnt(False,False,False)
for n,s in (('A td限段 无名字',A),('B cd限rdata 无名字',B),('C 双限 无名字',C),('D td限段+名字',D),('E 双限+名字',E),('F 不设段限 无名字',F)):
    print('%-22s %d'%(n,len(s)))
# 差异集
dE=[k for k in D if k not in E]
print('\nD-E (名字在但 cd 不落 .rdata) 数=%d'%len(dE))
for k in dE:
    td=dw(k+12); cd=dw(k+16)
    print('  COL %08x name=%s td=%08x(%s) cd=%08x(%s)'%(k,P.cstr(td+8,60).decode('latin1','replace'),td,P.where(td),cd,P.where(cd)))
dD=[k for k in E if k not in D]
print('E-D 数=%d %s'%(len(dD),[hex(x) for x in dD[:6]]))
# 反控：把名字前缀改成 VC7 风格（.?AV 必须）看是否仍 1214
nm_all=[P.cstr(dw(k+12)+8,160) for k in sorted(E)]
import collections
print('名字前缀分布:',collections.Counter(n[:3] for n in nm_all if n))
