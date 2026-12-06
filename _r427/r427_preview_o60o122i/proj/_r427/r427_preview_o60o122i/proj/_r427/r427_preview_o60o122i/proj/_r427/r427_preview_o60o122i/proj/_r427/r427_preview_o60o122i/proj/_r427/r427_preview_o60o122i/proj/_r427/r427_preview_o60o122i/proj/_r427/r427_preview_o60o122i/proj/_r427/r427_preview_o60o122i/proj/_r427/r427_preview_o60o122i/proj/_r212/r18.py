# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']
TLO,THI=T['lo'],T['hi_virt']
def ents(lo,hi,name):
    out=[]; va=lo
    while va+8<=hi:
        o=X.r2o(va); a,b=struct.unpack_from('<II',R,o)
        out.append((va,a,b)); va+=8
    nz=[(v,a,b) for v,a,b in out if a or b]
    intx=[(v,a) for v,a,b in out if TLO<=a<THI]
    print('%s %08x..%08x slots=%d nonzero=%d text_ptr=%d'%(name,lo,hi,len(out),len(nz),len(intx)))
    for v,a,b in out:
        if a or b: print('   %08x: %08x %08x  %s'%(v,a,b,(X.cstr_at(a,40) if 0x7e1000<=a<0x813000 and X.cstr_at(a,40) else '')))
    return out
a=ents(0x815da8,0x815dbc,'xc2')
b=ents(0x812000,0x815da4,'xc1')
allt=[(v,p) for v,p,q in a+b if TLO<=p<THI]
print('== text pointers in init tables: %d =='%len(allt))
for v,p in allt[:40]: print('   %08x -> %08x'%(v,p))
for t in (0x7d36ac,0x7d36d5,0x7d3482,0x7d3374,0x7d9fac,0x7d9fbd,0x6be0cb,0x7dc1aa,0x7cd917,0x7d5f31):
    print('  %08x in init tables: %s'%(t,[hex(v) for v,p in allt if p==t]))
