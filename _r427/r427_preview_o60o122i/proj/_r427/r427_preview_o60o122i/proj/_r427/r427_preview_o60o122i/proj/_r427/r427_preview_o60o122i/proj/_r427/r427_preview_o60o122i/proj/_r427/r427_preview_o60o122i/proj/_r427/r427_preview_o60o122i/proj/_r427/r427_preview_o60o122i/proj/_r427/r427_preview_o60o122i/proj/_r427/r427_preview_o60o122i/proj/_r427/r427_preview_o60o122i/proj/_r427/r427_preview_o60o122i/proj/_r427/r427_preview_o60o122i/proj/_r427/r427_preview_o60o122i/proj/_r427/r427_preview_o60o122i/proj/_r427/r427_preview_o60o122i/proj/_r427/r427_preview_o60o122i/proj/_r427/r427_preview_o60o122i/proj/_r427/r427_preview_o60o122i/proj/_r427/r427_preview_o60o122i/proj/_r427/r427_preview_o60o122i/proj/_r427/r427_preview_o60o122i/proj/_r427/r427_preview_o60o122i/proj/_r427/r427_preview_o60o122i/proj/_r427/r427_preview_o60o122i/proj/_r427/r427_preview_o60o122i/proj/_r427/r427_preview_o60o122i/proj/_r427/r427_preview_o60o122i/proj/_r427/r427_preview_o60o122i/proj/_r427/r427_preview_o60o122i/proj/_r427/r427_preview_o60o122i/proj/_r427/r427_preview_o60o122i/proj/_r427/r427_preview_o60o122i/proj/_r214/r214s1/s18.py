# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def census(va):
    tok='[0x%x]'%va; rd=[];wr=[]
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi); o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            if tok in ops:
                wm=mn in ('mov','and','or','xor','add','sub','not','neg') and ',' in ops and ops.split(',')[0].strip().endswith(tok)
                (wr if wm else rd).append((a,mn,ops))
    return rd,wr
for v in (0xb7852c,0x87c590,0x87c594,0xb782b4):
    rd,wr=census(v)
    print('0x%x R=%d W=%d'%(v,len(rd),len(wr)))
    for h in wr[:6]: print('   W %08x %s %s'%h)
print('=== 0x7da0f1 head 24 (probe LCID 源) ===')
o=X.r2o(0x7da0f1); n=0
for i in X.md_d.disasm(R[o:o+0xa0],0x7da0f1):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>26: break
print('=== 0x7dc5dc head 26 ===')
o=X.r2o(0x7dc5dc); n=0
for i in X.md_d.disasm(R[o:o+0xc0],0x7dc5dc):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>26: break
