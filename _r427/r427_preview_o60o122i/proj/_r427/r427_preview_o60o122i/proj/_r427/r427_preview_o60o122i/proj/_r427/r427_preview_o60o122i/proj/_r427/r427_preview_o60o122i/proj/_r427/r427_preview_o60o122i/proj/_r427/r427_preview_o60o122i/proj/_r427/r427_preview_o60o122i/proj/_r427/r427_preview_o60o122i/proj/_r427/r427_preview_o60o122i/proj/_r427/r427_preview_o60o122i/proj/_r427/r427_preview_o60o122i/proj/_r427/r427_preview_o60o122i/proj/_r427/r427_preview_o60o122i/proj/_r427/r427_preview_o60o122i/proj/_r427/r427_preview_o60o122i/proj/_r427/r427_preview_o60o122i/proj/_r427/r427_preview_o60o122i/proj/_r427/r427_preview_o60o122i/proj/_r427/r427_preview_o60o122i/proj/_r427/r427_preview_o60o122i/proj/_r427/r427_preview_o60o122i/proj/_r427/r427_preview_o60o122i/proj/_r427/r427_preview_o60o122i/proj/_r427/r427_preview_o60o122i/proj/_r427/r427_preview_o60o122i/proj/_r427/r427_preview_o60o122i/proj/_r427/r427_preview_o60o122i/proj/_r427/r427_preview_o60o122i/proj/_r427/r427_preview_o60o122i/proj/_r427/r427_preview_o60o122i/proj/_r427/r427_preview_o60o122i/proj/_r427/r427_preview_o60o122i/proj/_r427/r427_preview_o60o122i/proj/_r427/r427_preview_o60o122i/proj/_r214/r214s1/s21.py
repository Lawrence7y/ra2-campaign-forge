# -*- coding: utf-8 -*-
import sys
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
for v in (0xb78570,0xb7859c,0xb7852c,0xb78840,0xb78a64):
    rd,wr=census(v)
    print('0x%x R=%d W=%d  W=%s'%(v,len(rd),len(wr),[hex(a) for a,_,_ in wr]))
