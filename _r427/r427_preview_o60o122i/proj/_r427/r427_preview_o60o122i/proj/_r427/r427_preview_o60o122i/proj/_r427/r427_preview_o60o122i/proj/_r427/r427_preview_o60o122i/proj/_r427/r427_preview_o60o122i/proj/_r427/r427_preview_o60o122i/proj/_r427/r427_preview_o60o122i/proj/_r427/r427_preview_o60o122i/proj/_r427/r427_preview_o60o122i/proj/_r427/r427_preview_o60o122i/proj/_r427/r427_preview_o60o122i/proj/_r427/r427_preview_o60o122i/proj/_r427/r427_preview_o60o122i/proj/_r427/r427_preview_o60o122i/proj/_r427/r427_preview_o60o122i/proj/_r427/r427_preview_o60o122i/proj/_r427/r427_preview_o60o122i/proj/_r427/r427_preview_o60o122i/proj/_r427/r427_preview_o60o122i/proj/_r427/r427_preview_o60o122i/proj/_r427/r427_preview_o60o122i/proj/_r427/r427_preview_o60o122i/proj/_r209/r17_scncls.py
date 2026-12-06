# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RD=[x for x in P.SECS if x['name']=='.rdata'][0]
lo,hi=RD['rawptr'],RD['rawptr']+RD['rawsize']
# 1) find type descriptor strings ending with @@
names={}
i=lo
while i<hi-8:
    if P.RAW[i]==ord('.'):
        e=P.RAW.find(b'\0',i,i+150)
        if e>0:
            s=P.RAW[i:e]
            if s.startswith(b'.?A') and s.endswith(b'@@'):
                va=RD['lo']+(i-RD['rawptr'])
                names[va]=s.decode('latin1')
                i=e+1; continue
    i+=1
print('TD name strings: %d'%len(names))
scn={k:v for k,v in names.items() if 'Scenario' in v or 'House' in v or 'Game' in v}
for k,v in sorted(scn.items()): print('  0x%x %s'%(k,v))
# 2) reverse: for each interesting name, find COL (COL+0xc==TDva) and vtables (vt-4==COL)
def find_col(tdva):
    out=[]
    for s in P.SECS:
        if 'name' not in s: continue
        if s['name'] not in ('.rdata','.data'): continue
        for o in range(s['rawptr'],s['rawptr']+s['rawsize']-0x14,4):
            if P.RAW[o+0xc:o+0x10]==tdva.to_bytes(4,'little'):
                out.append(s['lo']+(o-s['rawptr']))
    return out
def find_vt(colva):
    out=[]
    for s in P.SECS:
        if s['name'] not in ('.rdata','.data'): continue
        for o in range(s['rawptr'],s['rawptr']+s['rawsize']-4,4):
            if P.RAW[o:o+4]==colva.to_bytes(4,'little'):
                out.append(s['lo']+(o-s['rawptr'])+4)
    return out
for k,v in sorted(scn.items()):
    cols=find_col(k)
    print('TD 0x%x %s cols=%s'%(k,v,[hex(c) for c in cols]))
    for c in cols[:4]:
        vts=find_vt(c)
        print('   col 0x%x mdisp=%d vts=%s'%(c,P.dw(c+4),[hex(x) for x in vts]))
