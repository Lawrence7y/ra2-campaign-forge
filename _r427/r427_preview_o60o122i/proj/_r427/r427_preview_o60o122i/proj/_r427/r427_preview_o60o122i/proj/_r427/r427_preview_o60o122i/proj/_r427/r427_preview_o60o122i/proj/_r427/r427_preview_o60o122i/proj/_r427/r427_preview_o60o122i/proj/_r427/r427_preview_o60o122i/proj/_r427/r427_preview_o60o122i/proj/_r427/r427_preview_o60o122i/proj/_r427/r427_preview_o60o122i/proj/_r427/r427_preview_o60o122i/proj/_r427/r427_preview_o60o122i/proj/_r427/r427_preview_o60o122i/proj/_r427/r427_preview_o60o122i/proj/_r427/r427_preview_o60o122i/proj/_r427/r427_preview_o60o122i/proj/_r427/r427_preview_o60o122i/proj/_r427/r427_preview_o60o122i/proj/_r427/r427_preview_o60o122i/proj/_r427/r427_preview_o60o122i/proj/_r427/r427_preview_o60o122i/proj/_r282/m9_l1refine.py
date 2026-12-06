#!/usr/bin/env python3
# R282 main: refine L1. Hypothesis: disp == COL.mdisp when the vtable's host IS this object;
# when the store targets a SUBOBJECT base, the installed view is the subobject's own view (mdisp 0
# relative to the subobject). Test: among mismatches, is disp != 0 and COL.mdisp == 0 ?
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
cols=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x13,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: cols.append((va,dw(va+4),nm,dw(va+0x10)))
COLSET={c[0] for c in cols}
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in COLSET:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
sites=[]; i=0
while True:
    i=text.find(b'\xc7',i)
    if i<0: break
    if i+7<=len(text):
        modrm=text[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=len(text):
                imm=struct.unpack_from('<i',text,p)[0]
                if imm in VT:
                    raw=text[i:p+4]
                    if mod==2: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',raw,q)[0]
                    elif mod==1: q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',raw,q)[0]
                    elif mod==0 and rm==5: disp=None
                    else: disp=0
                    sites.append((0x401000+i,disp,imm,VT[imm][1],VT[imm][2]))
    i+=1
cat=collections.Counter()
for a,disp,imm,m,nm in sites:
    m = m-0x100000000 if m>0x7fffffff else m
    if disp is None: cat['absolute_base']+=1
    elif disp==m: cat['disp==mdisp']+=1
    elif disp!=0 and m==0: cat['subobj_base mdisp0']+=1
    elif disp==0 and m!=0: cat['main_base subview']+=1
    else: cat['other']+=1
print('L1 categorised:', dict(cat))
print('  total %d'%len(sites))
oth=[(a,disp,imm,m,nm) for a,disp,imm,m,nm in sites if not (disp is None or disp==m or (disp!=0 and m==0) or (disp==0 and m!=0))]
print('  OTHER %d sample:'%len(oth), [(hex(a),disp,m,nm) for a,disp,imm,m,nm in oth[:12]])
print('=== 0x5518 stores: full list, all match mdisp? ===')
s5518=[(a,disp,imm,m,nm) for a,disp,imm,m,nm in sites if disp==0x5518]
print('  count %d'%len(s5518))
for a,disp,imm,m,nm in s5518: print('    @0x%x imm=0x%x %s mdisp=%d MATCH=%s'%(a,imm,nm,m,disp==(m-0x100000000 if m>0x7fffffff else m)))
