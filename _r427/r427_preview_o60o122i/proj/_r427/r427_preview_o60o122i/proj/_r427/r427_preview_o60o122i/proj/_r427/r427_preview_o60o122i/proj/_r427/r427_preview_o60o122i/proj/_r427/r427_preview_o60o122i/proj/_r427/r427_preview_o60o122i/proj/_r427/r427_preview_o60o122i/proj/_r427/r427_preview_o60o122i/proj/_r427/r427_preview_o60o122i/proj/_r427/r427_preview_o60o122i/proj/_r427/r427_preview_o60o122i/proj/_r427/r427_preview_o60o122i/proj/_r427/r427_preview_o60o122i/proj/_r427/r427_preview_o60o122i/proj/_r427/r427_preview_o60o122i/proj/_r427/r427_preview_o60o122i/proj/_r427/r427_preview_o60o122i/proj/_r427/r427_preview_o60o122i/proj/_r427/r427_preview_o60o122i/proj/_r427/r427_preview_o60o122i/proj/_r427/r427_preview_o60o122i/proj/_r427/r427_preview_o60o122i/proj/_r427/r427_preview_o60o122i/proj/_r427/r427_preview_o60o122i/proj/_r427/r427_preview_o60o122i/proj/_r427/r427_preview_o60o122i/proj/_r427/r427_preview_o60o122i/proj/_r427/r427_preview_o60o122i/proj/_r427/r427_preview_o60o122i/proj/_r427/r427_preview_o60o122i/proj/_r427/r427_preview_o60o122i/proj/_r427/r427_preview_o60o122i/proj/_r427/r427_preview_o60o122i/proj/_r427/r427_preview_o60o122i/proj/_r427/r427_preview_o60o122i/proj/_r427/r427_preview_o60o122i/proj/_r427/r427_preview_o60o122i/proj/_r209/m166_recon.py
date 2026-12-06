# -*- coding: utf-8 -*-
"""R209-s16 m166：1214 与 1209 口径调和 —— vtables 位置数 vs 唯一 COL 数"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
TLO=P.B['.text']['lo']; THI=P.B['.text']['hi_file']
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
def name_of(tv):
    if not (RLO<=tv<RHI-24): return None
    td=dw(tv+12); cd=dw(tv+16)
    if not td or not cd: return None
    if P.where(cd)!='.rdata': return None
    if P.where(td) not in ('.data','.rdata'): return None
    nm=P.cstr(td+8,160)
    return nm.decode('latin1') if nm else None
cols={}; othername={}
for idx,v in enumerate(vals):
    va=RLO+idx*4
    nm=name_of(v)
    if nm is None: continue
    if nm[:3] in ('.?A','.?V','.?U'): cols[va]=nm
    else: othername[va]=nm
print('COL(.?A/.?V/.?U)=%d  COL(其它名字)=%d  合计有名字的=%d'%(len(cols),len(othername),len(cols)+len(othername)))
print('其它名字样本:',[(hex(a),n[:36]) for a,n in list(othername.items())[:12]])
# vtable 位置：.rdata 中值等于某个 COL 指针的 dword
vtpos=[]; refcount={}
for idx,v in enumerate(vals):
    va=RLO+idx*4
    if v in cols:
        vtpos.append(va); refcount[v]=refcount.get(v,0)+1
print('vtable 位置数(值指向 COL)=%d  唯一 COL 被引用=%d'%(len(vtpos),len(refcount)))
multi={k:c for k,c in refcount.items() if c>1}
print('被多个位置引用的 COL 数=%d'%len(multi))
for k,c in sorted(multi.items()):
    print('   COL %08x (%s) 被 %d 处引用: %s'%(k,cols[k][:40],c,[hex(x) for x,v in zip(vtpos,[dw(x) for x in vtpos]) if v==k]))
# 反控：唯一 COL 未被任何 vtable 位置引用
unref=[k for k in cols if k not in refcount]
print('未被引用的 COL 数=%d %s'%(len(unref),[hex(x) for x in unref[:10]]))
