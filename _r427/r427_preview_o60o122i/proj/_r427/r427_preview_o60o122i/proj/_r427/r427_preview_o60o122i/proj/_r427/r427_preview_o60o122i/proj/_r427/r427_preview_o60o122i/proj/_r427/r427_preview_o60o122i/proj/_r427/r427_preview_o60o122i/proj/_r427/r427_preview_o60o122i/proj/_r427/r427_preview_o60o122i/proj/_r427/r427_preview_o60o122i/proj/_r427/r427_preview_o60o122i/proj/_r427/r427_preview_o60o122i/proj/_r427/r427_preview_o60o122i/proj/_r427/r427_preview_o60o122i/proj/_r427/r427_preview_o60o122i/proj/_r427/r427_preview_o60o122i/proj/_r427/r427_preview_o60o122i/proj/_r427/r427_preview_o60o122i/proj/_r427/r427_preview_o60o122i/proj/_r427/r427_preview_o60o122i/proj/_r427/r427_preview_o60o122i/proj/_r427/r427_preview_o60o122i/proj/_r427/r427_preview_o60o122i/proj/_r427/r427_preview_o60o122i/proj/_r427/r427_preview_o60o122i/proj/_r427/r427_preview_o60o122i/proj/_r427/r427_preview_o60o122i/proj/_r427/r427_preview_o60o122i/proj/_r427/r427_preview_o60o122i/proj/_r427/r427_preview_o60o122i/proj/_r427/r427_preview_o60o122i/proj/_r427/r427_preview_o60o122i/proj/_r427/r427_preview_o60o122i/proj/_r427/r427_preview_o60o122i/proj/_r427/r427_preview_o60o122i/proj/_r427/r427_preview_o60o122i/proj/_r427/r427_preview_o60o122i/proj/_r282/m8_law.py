#!/usr/bin/env python3
# R282 main: two candidate GLOBAL LAWS, each with positive/negative controls.
#  L1 (vptr placement): every "mov [reg+disp], <vtableVA>" store has disp == COL.mdisp of that vtable.
#  L2 (CHD array size): len(BCD array) == BCD[0].numContainedBases + 1  for every class CHD.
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

def cols_all():
    r=[]
    for sec in ('.rdata','.data'):
        b,sp=raw_span(sec)
        for va in range(b,b+sp-0x13,4):
            if dw(va)!=0: continue
            nm=tdn(dw(va+0xc))
            if nm: r.append((va,dw(va+4),nm,dw(va+0x10)))
    return r
cols=cols_all(); COLSET={c[0] for c in cols}
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in COLSET:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))

tb=sec_of(0x401000)[1]; TSZ=0x3df38d; text=B[tb:tb+TSZ]
def scan(vtset):
    out=[]; i=0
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
                    if imm in vtset:
                        raw=text[i:p+4]
                        if mod==2:
                            q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<i',raw,q)[0]
                        elif mod==1:
                            q=2+(1 if rm==4 else 0); disp=struct.unpack_from('<b',raw,q)[0]
                        elif mod==0 and rm==5: disp=None      # absolute [disp32], no object base
                        else: disp=0
                        out.append((0x401000+i,disp,imm,raw.hex(' ')))
        i+=1
    return out

sites=scan(set(VT))
print('=== L1: vptr store disp == COL.mdisp ===')
ok=bad=abs_=0; bads=[]
for a,disp,imm,by in sites:
    if disp is None: abs_+=1; continue
    m=VT[imm][1]
    m = m-0x100000000 if m and m>0x7fffffff else m
    if disp==m: ok+=1
    else: bad+=1; bads.append((a,disp,m,VT[imm][2],by))
print('  sites %d  match %d  mismatch %d  absolute-addr-base %d'%(len(sites),ok,bad,abs_))
print('  mismatch sample:', bads[:10])
print('  NEG CONROL: compare against mdisp+4 -> expect ~all mismatch')
ok2=sum(1 for a,disp,imm,by in sites if disp is not None and disp==((VT[imm][1]+4)&0xffffffff))
print('    disp==mdisp+4 count %d'%ok2)
print('  NEG CONROL2: compare against 0 (only mdisp-0 vtables) -> %d'%sum(1 for a,disp,imm,by in sites if disp==0))

print('=== L2: CHD array length == numContainedBases(slot0)+1 ===')
def chd_ok(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return None
    p0=dw(arr)
    if p0 is None: return None
    ncb=dw(p0+4)
    nm0=tdn(dw(p0))
    names=[tdn(dw(dw(arr+4*i) or 0)) for i in range(n)]
    if nm0 is None or any(x is None for x in names): return None
    return (n,ncb,nm0,names)
chds=sorted({c[3] for c in cols})
good=badd=0; badds=[]
for chd in chds:
    r=chd_ok(chd)
    if r is None: continue
    n,ncb,nm0,names=r
    if n==ncb+1: good+=1
    else: badd+=1; badds.append((hex(chd),nm0,n,ncb))
print('  CHDs parsed ok=%d mismatch=%d'%(good,badd))
print('  mismatch sample:', badds[:10])
print('  NEG CONROL: n == ncb (no +1) -> %d'%sum(1 for chd in chds if (chd_ok(chd) or (0,0,0,0))[0]==(chd_ok(chd) or (0,-1,0,0))[1]))
