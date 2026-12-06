# -*- coding: utf-8 -*-
import sys,re,struct,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO,TRAW=S['lo'],P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
THI=TLO+S['rawsize']
def istext(v): return TLO<=v<THI
print('text=[0x%x,0x%x) secs=%s'%(TLO,THI,[(s['name'],hex(s['lo']),hex(s['hi_file'])) for s in P.SECS]))
def vt(va,limit=40):
    out=[]
    for k in range(limit):
        v=P.dw(va+4*k)
        if v is None or not istext(v): break
        out.append(v)
    return out
for name,addr in (('obj[0]=0x7eab58',0x7eab58),('obj[4]=0x7eab3c',0x7eab3c),('obj[8]=0x7eab34',0x7eab34),
                  ('obj[0xc]=0x7eab2c',0x7eab2c),('contA=0x7eac08',0x7eac08),('contB=0x7eabe8',0x7eabe8),('contC=0x7eabc8',0x7eabc8),
                  ('vec=0xa83c98',0xa83c98)):
    sl=vt(addr)
    print('%-18s @0x%x slots=%d %s'%(name,addr,len(sl),[hex(x) for x in sl]))
    print('    bytes',P.RAW[P.r2o(addr):P.r2o(addr)+4*len(sl)+8].hex())
# RTTI COL check for each (-4)
for addr in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,0x7eac08,0x7eabe8,0x7eabc8,0xa83c98):
    col=P.dw(addr-4); td=P.dw(col) if col and P.r2o(col) else None
    nm=None
    if td and P.r2o(td):
        no=P.dw(td+0xc)
        nm=P.cstr(no,200) if no else None
    print('  RTTI 0x%x: col=0x%x td=0x%x name=%r'%(addr,col or 0,td or 0,nm))
# who references 0x5113f0 as imm32 and which vtables contain the House family
fam=[0x510fb0,0x510e10,0x510ed0,0x510f60,0x5117d0,0x5113f0,0x511648-1,0x68c030]
cur=0; refs={}
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur)
        for t in fam:
            if '0x%x'%t in op: refs.setdefault(t,[]).append((a,mn,op))
    cur += (consumed+1) if consumed<n and consumed>0 else (1 if consumed==0 and cur<len(TRAW) else n)
for t in fam: print('refs 0x%x: %d %s'%(t,len(refs.get(t,[])),[(hex(a),m,o) for a,m,o in refs.get(t,[])][:14]))
