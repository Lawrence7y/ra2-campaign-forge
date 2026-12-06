import sys; sys.path.insert(0,'_r279')
from n_util import *
import capstone
IB=0x400000
T0,T1=0x401000,0x401000+0x3df38d
def stream(step=0x8000):
    va=T0
    while va<T1:
        n=min(step,T1-va)
        b=rd(va,n)
        if b:
            for i in MD.disasm(b,va):
                yield i
        va+=n
# 1) 0x1544 / 0xf94 / 0x3c immediates in whole .text
imm={0x1544:[],0xf94:[],0x3c:[]}
for i in stream():
    for tgt in imm:
        if i.mnemonic.startswith('lea') or i.mnemonic.startswith('add') or i.mnemonic.startswith('mov') or i.mnemonic.startswith('cmp') or i.mnemonic.startswith('sub') or i.mnemonic.startswith('imul'):
            if ('0x%x'%tgt) in i.op_str or (' %d'%tgt) in i.op_str:
                imm[tgt].append((i.address,i.mnemonic,i.op_str))
for k,v in imm.items():
    print('IMM 0x%x count=%d'%(k,len(v)))
    for a,m,o in v[:40]: print('  0x%x  %s %s'%(a,m,o))
