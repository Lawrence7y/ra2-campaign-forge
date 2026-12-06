# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
for s in (0x7e11c4,0x7e12a8,0x7e12b0,0x7e12d4,0x7e131c,0x7e1320,0x7e1278,0x7e1344,0x7e11bc):
    print(hex(s),X.iatn(s))
print('=== full bodies (bounded 1200B) ===')
for a in (0x7d9729,0x7d10c2):
    o=X.r2o(a); ins=list(X.md_d.disasm(X.RAW[o:o+1200],a))
    print('--- 0x%x n=%d bytesum(first60)=%d'%(a,len(ins),sum(i.size for i in ins[:60])))
    for i in ins[60:130]:
        print('%08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
