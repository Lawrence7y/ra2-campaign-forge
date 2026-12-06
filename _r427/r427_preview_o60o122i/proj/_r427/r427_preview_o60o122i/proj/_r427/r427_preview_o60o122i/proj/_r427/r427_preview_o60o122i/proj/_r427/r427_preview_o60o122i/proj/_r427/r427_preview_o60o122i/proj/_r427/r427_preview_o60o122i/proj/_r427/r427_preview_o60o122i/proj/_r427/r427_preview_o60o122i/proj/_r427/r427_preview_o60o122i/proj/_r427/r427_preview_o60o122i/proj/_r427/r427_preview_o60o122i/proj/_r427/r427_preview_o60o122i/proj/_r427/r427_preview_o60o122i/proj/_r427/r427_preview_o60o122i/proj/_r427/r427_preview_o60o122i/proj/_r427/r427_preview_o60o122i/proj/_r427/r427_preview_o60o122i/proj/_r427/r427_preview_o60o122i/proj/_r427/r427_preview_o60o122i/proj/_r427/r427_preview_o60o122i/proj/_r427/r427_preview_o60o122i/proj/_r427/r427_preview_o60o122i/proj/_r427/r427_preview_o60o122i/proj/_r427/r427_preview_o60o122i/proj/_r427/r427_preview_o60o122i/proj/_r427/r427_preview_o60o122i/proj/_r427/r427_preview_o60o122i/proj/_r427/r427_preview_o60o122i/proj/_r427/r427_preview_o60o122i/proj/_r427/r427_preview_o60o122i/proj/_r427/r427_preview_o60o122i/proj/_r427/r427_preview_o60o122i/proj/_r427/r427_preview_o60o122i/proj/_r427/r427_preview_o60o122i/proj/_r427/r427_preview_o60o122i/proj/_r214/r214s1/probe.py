# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(a,nmax=0x260):
    o=X.r2o(a); ins=list(X.md_d.disasm(R[o:o+nmax],a))
    print('--- 0x%x  n=%d bytes=%d ret=%d'%(a,len(ins),sum(i.size for i in ins),sum(1 for i in ins if i.mnemonic.startswith('ret'))))
    for i in ins:
        t='%08x %-8s %s'%(i.address,i.mnemonic,i.op_str)
        print(t)
        if i.mnemonic.startswith('ret'): break
for a in (0x7d9729,0x7d10c2):
    dump(a)
print('=== IAT slot names near 0x7e12xx ===')
for s in (0x7e12d4,0x7e12c8,0x7e1278,0x7e11e4,0x7e11e0):
    print(hex(s),X.iatn(s))
