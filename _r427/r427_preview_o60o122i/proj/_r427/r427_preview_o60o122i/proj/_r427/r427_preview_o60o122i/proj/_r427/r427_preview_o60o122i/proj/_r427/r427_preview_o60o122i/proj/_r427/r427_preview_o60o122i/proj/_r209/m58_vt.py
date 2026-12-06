# -*- coding: utf-8 -*-
"""R209-s10: 修正版 —— COL 在 .rdata、TD/CHD 在 .data；CHD pClassDescriptor 在 +0x10；
   基类数组项 pTypeDescriptor 在 +0x0。全 .rdata 枚举所有 vtable 并建立 388 个 73B 体的槽位映射。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']); DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def align4(x): return (x+3)&~3
def txt(va,lo,hi):
    return lo<=va<hi
def tdname(td):
    if not td: return None
    if not (txt(td,RD[0],RD[1]) or txt(td,DA[0],DA[1])): return None
    n=P.cstr(td+8,200)
    return n.decode('latin1') if n and n.startswith(b'.?A') else None
def colinfo(col):
    if not col: return None
    if not (txt(col,RD[0],RD[1]) or txt(col,DA[0],DA[1])): return None
    if P.dw(col)!=0: return None               # COL.signature == 0
    td=P.dw(col+0xc); nm=tdname(td)
    if not nm: return None
    chd=P.dw(col+0x10); ci=None
    if chd and (txt(chd,RD[0],RD[1]) or txt(chd,DA[0],DA[1])):
        n=P.dw(chd+8); pa=P.dw(chd+0xc); bases=[]
        if pa and n and 0<n<32:
            for i in range(n):
                e=P.dw(pa+4*i)
                bases.append(tdname(e) if e else None)
        ci={'sig':P.dw(chd),'attr':P.dw(chd+4),'numBase':n,'bases':bases}
    return {'col':col,'td':td,'name':nm,'chd':chd,'chdinfo':ci}
def slots(vt,cap=64):
    out=[]
    for s in range(cap):
        v=P.dw(vt+4*s)
        if not v: break
        sec=P.where(v)
        if sec not in ('.text','.rdata'): break
        out.append((s,v,sec))
    return out

# --- 全 .rdata 扫 COL：+0 为 0 且 +0xc 指向合法 TD ---
vts={}
for col in range(RD[0]+4,RD[1],4):
    ci=colinfo(col)
    if ci: vts[col+4]=ci
print('vtable_count',len(vts))
# --- 388 家族 ---
fam=[0x40b300,0x40bbc0]  # placeholder
import subprocess
FAMILY=json.load(open('_r209/m57.json'))['family']['members']
FAMILY=[int(x,16) for x in FAMILY]
FS=set(FAMILY)
res={'vtable_count':len(vts),'family_count':len(FAMILY)}
# 家族成员作为 slot0 的表
as_slot0=[]
for vt,ci in vts.items():
    sl=slots(vt)
    if sl and sl[0][1] in FS: as_slot0.append((vt,ci['name']))
res['family_as_slot0']=len(as_slot0)
res['family_as_slot0_sample']=[(hex(a),b) for a,b in as_slot0[:6]]
# 每个家族成员在各表里的位置
pos={}
for vt,ci in vts.items():
    for s,v,sec in slots(vt):
        if v in FS: pos.setdefault(v,[]).append((hex(vt),ci['name'],s))
res['family_positions']=len(pos)
res['family_positions_nonslot0']={hex(k):v for k,v in pos.items() if not any(s==0 for _,_,s in v)}
res['family_unmapped']=[hex(v) for v in FAMILY if v not in pos]
# 目标五表
tgt={}
for vt in (0x7e4db8,0x7e4dd8,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8):
    ci=vts.get(vt); sl=slots(vt)
    tgt[hex(vt)]={'rtti':ci and {'name':ci['name'],'td':hex(ci['td']),'chd':hex(ci['chd']) if ci['chd'] else None,'numBase':(ci['chdinfo'] or {}).get('numBase'),'bases':(ci['chdinfo'] or {}).get('bases')},
                  'nslots':len(sl),'slots':[(s,hex(v),sec) for s,v,sec in sl]}
res['targets']=tgt
# 四张 VectorClass<PAV*TypeClass> 系表（0x7eac08/28/48/68/88/a8/c8 及邻居）
res['pav_family']={hex(vt):vts[vt]['name'] for vt in sorted(vts) if 'PBV' in vts[vt]['name'] and 'TypeClass' in vts[vt]['name']}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
