# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
T=P.B['.text']
def tdname(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    s=RAW[o:e].decode('latin1') if e>0 else ''
    return s if s.startswith('.?A') else None
def rtti(vt):
    c=dw(vt-4)
    if c is None or r2o(c) is None: return (None,None,[],0)
    sig,off,cd,pTD,pCHD=struct.unpack_from('<IIIII',RAW,r2o(c))
    bases=[]
    if r2o(pCHD):
        cs,at,nb,ba=struct.unpack_from('<IIII',RAW,r2o(pCHD))
        if 0<nb<20:
            for k in range(nb):
                p=dw(ba+4*k)
                if p and r2o(p): bases.append(tdname(dw(p)))
    n=0
    while True:
        v=dw(vt+4*n)
        if v is None or not (T['lo']<=v<T['hi_file']): break
        n+=1
    return (c,tdname(pTD),bases,n)
for vt in (0x7e1964,0x7e195c,0x7e2104,0x7e2070,0x7e2198,0x7ea6fc,0x7e36d4,0x7ea564,0x7ea57c,0x7f3728):
    c,nm,b,n=rtti(vt)
    print('vt=0x%08x COL=0x%-8s slots=%-2d %-52s bases=%s'%(vt,('%x'%c) if c else 'none',n,nm,b))
print()
print('== .data ctor tables ==')
def run(lo,lim=6000):
    n=0
    while n<lim:
        v=dw(lo+4*n)
        if v is None or not (T['lo']<=v<T['hi_file']): break
        n+=1
    return n
for lo,hi in ((0x812004,0x815da4),(0x815da8,0x815dbc)):
    n=run(lo)
    print('   table lo=0x%x  count=%d  declared_hi=0x%x  computed_hi_excl=0x%x  terminator=0x%08x  match=%s'%(
        lo,n,hi,lo+4*n,dw(lo+4*n) or 0,(lo+4*n)==hi))
    print('      entries:',[hex(dw(lo+4*k)) for k in range(min(n,8))])
print('== is 0x6bb9a0 / 0x7cd80f / 0x7cbdaf in table? ==')
lo=0x812004; vals={}
for k in range(3944):
    vals.setdefault(dw(lo+4*k),[]).append(lo+4*k)
for t in (0x6bb9a0,0x7cd80f,0x7cbdaf,0x429200,0x4e7ce0,0x7cd8ea):
    idx=vals.get(t)
    print('   0x%08x -> %s'%(t,[('idx%d@0x%x'%((x-lo)//4,x)) for x in idx] if idx else 'NOT PRESENT'))
print('== neighbours of 0x6bb9a0 in table (search 0x6bb* entries) ==')
near=[( (dw(lo+4*k)), lo+4*k) for k in range(3944) if 0x6bb800<=dw(lo+4*k)<=0x6bc000]
print('  ', [(hex(a),hex(s)) for a,s in near][:10])
