#!/usr/bin/env python3
# R282 main: for every interface view vtable (mdisp 8 / 12 / 21784 / 1728), find the code sites that
# install it as a second vptr, and the enclosing function. Answers "who installs interface views".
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
COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
# vtable VA = slot+4 where slot holds COL ptr; validate next dword is code
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
# also: standalone views whose slot0 is not code-followed? none.
tb=sec_of(0x401000)[1]; text=B[tb:tb+0x3df38d]
sites=[]
i=0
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
                    sites.append((0x401000+i,disp,imm))
    i+=1
byvt=collections.Counter(s[2] for s in sites)
print('SITES %d  distinct_vt_installed %d'%(len(sites),len(byvt)))
cov=collections.Counter()
for vt,(col,m,nm) in VT.items():
    if m in (8,12,21784,1728): cov['mdisp%s_%s'%(m,'installed' if byvt.get(vt) else 'NOT_installed')]+=1
print('interface-view vptr installation coverage:', dict(sorted(cov.items())))
print('vtables never installed by any store: %d'%sum(1 for vt in VT if not byvt.get(vt)))
print('=== 21784 views: install sites ===')
for vt,(col,m,nm) in VT.items():
    if m==21784:
        print('   vt=0x%x %s  sites=%s'%(vt,nm,[hex(a) for a,d,i2 in sites if i2==vt]))
print('=== mdisp 12 views: install sites (first 6) ===')
c=0
for vt,(col,m,nm) in VT.items():
    if m==12:
        print('   vt=0x%x %-30s disps=%s sites=%s'%(vt,nm,sorted({d for a,d,i2 in sites if i2==vt}),[hex(a) for a,d,i2 in sites if i2==vt][:4]))
        c+=1
        if c>=6: break
