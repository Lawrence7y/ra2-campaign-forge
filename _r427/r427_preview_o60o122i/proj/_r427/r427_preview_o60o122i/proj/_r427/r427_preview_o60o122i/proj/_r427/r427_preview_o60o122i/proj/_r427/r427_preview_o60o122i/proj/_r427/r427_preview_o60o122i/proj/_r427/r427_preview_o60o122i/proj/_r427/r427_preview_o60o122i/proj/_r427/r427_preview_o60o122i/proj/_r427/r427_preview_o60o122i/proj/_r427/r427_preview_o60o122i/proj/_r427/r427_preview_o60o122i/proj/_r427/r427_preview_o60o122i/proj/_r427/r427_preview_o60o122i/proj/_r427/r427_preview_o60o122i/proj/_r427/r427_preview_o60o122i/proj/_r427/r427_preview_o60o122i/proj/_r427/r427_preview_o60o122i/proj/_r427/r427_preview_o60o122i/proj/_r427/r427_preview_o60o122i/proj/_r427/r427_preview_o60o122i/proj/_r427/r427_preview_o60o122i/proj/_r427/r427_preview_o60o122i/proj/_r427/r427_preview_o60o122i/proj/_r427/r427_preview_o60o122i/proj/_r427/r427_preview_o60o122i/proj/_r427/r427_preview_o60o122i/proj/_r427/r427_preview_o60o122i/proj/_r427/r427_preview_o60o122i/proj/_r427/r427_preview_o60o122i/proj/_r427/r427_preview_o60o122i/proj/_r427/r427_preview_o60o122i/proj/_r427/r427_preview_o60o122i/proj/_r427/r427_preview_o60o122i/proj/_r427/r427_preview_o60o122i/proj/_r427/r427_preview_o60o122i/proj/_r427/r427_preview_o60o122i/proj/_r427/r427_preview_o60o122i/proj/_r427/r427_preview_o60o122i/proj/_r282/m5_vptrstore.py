#!/usr/bin/env python3
# R282 main: locate every vptr-installation store in .text.
# Layout fact (verified): the dword at (vtable-4) CONTAINS the COL address. So vtable VAs are
# found by scanning .rdata/.data for dwords whose value is a valid COL VA, then vt = that VA + 4.
# Then scan .text for "mov dword ptr [reg+disp], imm32" (C7 /0 with mod!=3) whose imm32 is one of
# those vtable VAs; histogram the displacement.
# Self-tests: POS = 0x4105a9 (c7 06 imm=0x7e1f50) must be found; NEG = shifting every imm by +1 must drop it.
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
cols=cols_all()
COL2=collections.defaultdict(list)
for va,m,nm,chd in cols: COL2[(nm,m,chd)].append(va)
COLSET={c[0] for c in cols}
print('COLS %d'%len(cols))

# vtable VA = (dword slot holding a COL address) + 4
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in COLSET:
            # vt starts right after this COL-pointer slot
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VT[va+4]=(v, dw(v+4), tdn(dw(v+0xc)))
print('VTABLES %d  (expect 1216)'%len(VT))
print('  POS sample vt 0x7e1f50 ->', VT.get(0x7e1f50))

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
                        out.append((0x401000+i, mod, imm, text[i:p+4].hex(' ')))
        i+=1
    return out

sites=scan(set(VT))
print('VTABLE_STORE_SITES %d'%len(sites))
print('  POS CONTROL 0x4105a9 present:', any(a==0x4105a9 for a,_,_,_ in sites))
neg=scan({k+1 for k in VT})
print('  NEG CONTROL (imm+1) hits:', len(neg), '(expect 0)')
print('MOD_HISTO', dict(collections.Counter(s[1] for s in sites)))

# decode disp for mod==2 sites
def disp_of(by, mod):
    raw=bytes.fromhex(by)
    p=2
    if (raw[1]&7)==4: p+=1
    if mod==2: return struct.unpack_from('<i',raw,p)[0]
    if mod==1: return struct.unpack_from('<b',raw,p)[0]
    return 0
hist=collections.Counter()
detail={}
for a,mod,imm,by in sites:
    d=disp_of(by,mod)
    hist[d]+=1
    detail.setdefault(d,[]).append((a,imm,by))
print('DISP_HISTO top25', hist.most_common(25))
print('DISTINCT_DISP %d'%len(hist))
for k in (0x5518,0x5510,8,12,4,0x551c):
    print('--- disp 0x%x : %d'%(k,hist.get(k,0)))
    for a,imm,by in detail.get(k,[])[:10]:
        col,m,nm=VT[imm]
        print('     @0x%x imm=0x%x %s (COL 0x%x mdisp %d) bytes %s'%(a,imm,nm,col,m,by))
