# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n=22,maxb=140,label=''):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7cbed3,20,label='_initterm core')
print('== SEH prologue before 0x7d5b0e in [0x7d5a80,0x7d5b0e] ==')
lo,hi=0x7d5a80,0x7d5b0e
seg=R[X.r2o(lo):X.r2o(hi)]
for nm,pat in (('55 8bec',b'\x55\x8b\xec'),('6aff68',b'\x6a\xff\x68')):
    print(' ',nm,[hex(lo+m.start()) for m in re.finditer(re.escape(pat),seg)])
print('== prologue before 0x7dabe8 in [0x7da800,0x7dabe8] ==')
seg2=R[X.r2o(0x7da800):X.r2o(0x7dabe8)]
for nm,pat in (('55 8bec',b'\x55\x8b\xec'),('6aff68',b'\x6a\xff\x68')):
    print(' ',nm,[hex(0x7da800+m.start()) for m in re.finditer(re.escape(pat),seg2)][-6:])
dump(0x7d5b00,14,label='R6009 site 0x7d5b0e')
dump(0x7d5b30,14,label='R6009 site 0x7d5b3d')
dump(0x7dabdc,12,label='R6009 site 0x7dabe8')
