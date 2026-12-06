# -*- coding: utf-8 -*-
"""R209-s17 m217：77 个 TClassFactory COL 中 1 个无 vtable 的定位与归属"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
def named(td,m=256):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m); return None if e<0 else RAW[o:e].decode('latin1')
ro=RD['rawptr']; rend=ro+RD['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
cols={}
for v in vals:
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(td) not in ('.data','.rdata') or P.where(cd)!='.rdata': continue
    nm=named(td)
    if nm and nm[:3] in ('.?A','.?V','.?U'): cols[v]=nm
tc=sorted((v,n) for v,n in cols.items() if n.startswith('.?AV?$TClassFactory@'))
vtpos=[RLO+idx*4 for idx,v in enumerate(vals) if v in cols]
SLOT={}
for p in vtpos:
    vt=p+4; sl=[]; q=vt
    while q<RHI-4:
        f=dw(q)
        if f is None or f in cols: break
        if TLO<=f<THI: sl.append(f); q+=4
        elif f==0: q+=4
        else: break
        if len(sl)>400: break
    SLOT[vt]=sl
have={}
for vt in SLOT:
    c=dw(vt+0x14)
    if c in cols and cols[c].startswith('.?AV?$TClassFactory@'): have.setdefault(c,[]).append(vt)
miss=[(v,n) for v,n in tc if v not in have]
print('TClassFactory COL=%d 有 vtable 的=%d 无 vtable 的=%d'%(len(tc),len(have),len(miss)))
for v,n in miss:
    print('  无 vtable COL=%08x name=%s td=%08x'%(v,n,dw(v+12)))
    cnt=0; where=[]
    for s in P.SECS:
        blk=RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        q2=struct.pack('<I',v); i=0
        while True:
            j=blk.find(q2,i)
            if j<0: break
            cnt+=1; where.append((s['name'],s['lo']+j)); i=j+1
    print('     dword 引用=%d %s'%(cnt,[(a,hex(b)) for a,b in where[:8]]))
    for a,b in where[:8]:
        print('       @%s %08x 邻近: %s'%(a,b,RAW[r2o(b)-8:r2o(b)+16].hex() if r2o(b) else '-'))
print('\n=== 76 张表槽数分布 ===')
allslots=[len(SLOT[vt]) for vts in have.values() for vt in vts]
print(dict(collections.Counter(allslots)))
print('\n=== 76 张表（按 vt）===')
for vt in sorted(SLOT):
    c=dw(vt+0x14)
    if c in have:
        print('  vt %08x  %-46s 槽=%d %s'%(vt,cols[c],len(SLOT[vt]),[hex(x) for x in SLOT[vt]]))
json.dump({'tc':len(tc),'withvt':len(have),'miss':[[hex(v),n] for v,n in miss],
 'slotdist':dict(collections.Counter(allslots))},open('m217.json','w'),indent=1,ensure_ascii=False)
