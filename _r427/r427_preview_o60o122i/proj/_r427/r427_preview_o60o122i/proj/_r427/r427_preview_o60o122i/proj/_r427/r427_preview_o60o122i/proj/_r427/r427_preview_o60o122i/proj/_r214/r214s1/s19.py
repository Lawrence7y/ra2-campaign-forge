# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def decn(a,k):
    o=X.r2o(a); out=[]
    for i in X.md_d.disasm(R[o:o+1500],a):
        out.append(i)
        if len(out)>=k: break
    return out
print('=== 0x7da0f1 分派主干 0x7da13e..0x7da2b5 ===')
o=X.r2o(0x7da13e); n=0
for i in X.md_d.disasm(R[o:o+0x180],0x7da13e):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if i.mnemonic.startswith('ret'): break
print('=== 0x7dc5dc 分派 0x7dc620..0x7dc6f9 ===')
o=X.r2o(0x7dc620); n=0
for i in X.md_d.disasm(R[o:o+0x160],0x7dc620):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if i.mnemonic.startswith('ret'): break
