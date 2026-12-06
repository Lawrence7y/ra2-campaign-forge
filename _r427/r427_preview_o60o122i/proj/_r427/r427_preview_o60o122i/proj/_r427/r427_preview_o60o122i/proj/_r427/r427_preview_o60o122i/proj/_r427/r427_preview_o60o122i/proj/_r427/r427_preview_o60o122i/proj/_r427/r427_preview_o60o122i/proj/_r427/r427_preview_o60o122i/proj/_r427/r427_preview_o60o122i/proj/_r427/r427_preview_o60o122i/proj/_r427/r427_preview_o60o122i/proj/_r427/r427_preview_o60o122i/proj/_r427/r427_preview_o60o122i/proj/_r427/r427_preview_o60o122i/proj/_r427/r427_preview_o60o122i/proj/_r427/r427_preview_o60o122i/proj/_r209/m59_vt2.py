# -*- coding: utf-8 -*-
"""R209-s10b: vftable 枚举正解 = 在 .rdata/.data 中找「值为合法 COL 的 4 字节槽」，
   vftable 起始 = 该槽地址 + 4（COL 紧邻前置于 vfptr-4）。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']); DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdname(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200)
    return n.decode('latin1') if n and n.startswith(b'.?A') else None
COLCACHE={}
def colinfo(col):
    if col in COLCACHE: return COLCACHE[col]
    r=None
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        td=P.dw(col+0xc); nm=tdname(td)
        if nm:
            chd=P.dw(col+0x10); ci=None
            if chd and (inr(chd,RD) or inr(chd,DA)):
                n=P.dw(chd+8); pa=P.dw(chd+0xc); bases=[]
                if pa and n and 0<n<32 and (inr(pa,RD) or inr(pa,DA)):
                    for i in range(n):
                        e=P.dw(pa+4*i); bases.append(tdname(e) if e else None)
                ci={'sig':P.dw(chd),'attr':P.dw(chd+4),'numBase':n,'bases':bases}
            r={'col':col,'td':td,'name':nm,'chd':chd,'chdinfo':ci}
    COLCACHE[col]=r; return r
def slots(vt,cap=64):
    out=[]
    for s in range(cap):
        v=P.dw(vt+4*s)
        if not v: break
        sec=P.where(v)
        if sec not in ('.text','.rdata'): break
        out.append((s,v,sec))
    return out

vts={}
for lo,hi,sec in ((RD[0],RD[1],'.rdata'),(DA[0],DA[1],'.data')):
    o0=P.r2o(lo); o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        v=struct.unpack_from('<I',RAW,off)[0]
        ci=colinfo(v)
        if ci:
            vt=lo+(off-o0)+4
            if vts.get(vt) is None: vts[vt]=ci
FAMILY=[int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members']]
FS=set(FAMILY)
res={'vtable_count':len(vts),'family_count':len(FAMILY)}
pos={}
as0=[]
for vt,ci in vts.items():
    sl=slots(vt)
    if sl and sl[0][1] in FS: as0.append((vt,ci['name'],len(sl)))
    for s,v,sec in sl:
        if v in FS: pos.setdefault(v,[]).append((vt,ci['name'],s,len(sl)))
res['family_as_slot0']=len(as0)
res['family_mapped']=len(pos)
res['family_unmapped']=[hex(v) for v in FAMILY if v not in pos]
res['nonslot0']={hex(k):[(hex(a),b,s,n) for a,b,s,n in v] for k,v in pos.items() if not any(s==0 for _,_,s,_ in v)}
# 成员的 slot 位置分布
from collections import Counter
res['slot_hist']=dict(Counter(s for v in pos.values() for _,_,s,_ in v))
# 目标表
tgt={}
for vt in (0x7e4db8,0x7e4dd8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8):
    ci=vts.get(vt); sl=slots(vt)
    tgt[hex(vt)]={'name':ci and ci['name'],'td':ci and hex(ci['td']),'chd':(ci and ci['chd']) and hex(ci['chd']),
                  'numBase':ci and (ci['chdinfo'] or {}).get('numBase'),
                  'bases':ci and (ci['chdinfo'] or {}).get('bases'),
                  'nslots':len(sl),'slots':[(s,hex(v),sec) for s,v,sec in sl],
                  'slot0_in_family':bool(sl and sl[0][1] in FS)}
res['targets']=tgt
res['pav_like']={hex(vt):vts[vt]['name'] for vt in sorted(vts) if vts[vt]['name'] and 'PBV' in vts[vt]['name'] and 'TypeClass' in vts[vt]['name']}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
