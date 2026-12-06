# single-pass whole-.text scanner with op_str regex patterns; caches matches to pickle
import sys, re, pickle, time
sys.path.insert(0,'_r279')
from n_util import *
import capstone
T0,T1=0x401000,0x401000+0x3df38d
CACHE='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.pkl'
def build():
    t=time.time(); out=[]
    va=T0; step=0x10000
    while va<T1:
        n=min(step,T1-va); b=rd(va,n)
        if b:
            for i in MD.disasm(b,va):
                out.append((i.address,i.bytes,i.mnemonic,i.op_str))
        va+=n
    print('built %d insns in %.1fs'%(len(out),time.time()-t), file=sys.stderr)
    pickle.dump(out,open(CACHE,'wb'))
    return out
import os
if os.path.exists(CACHE) and os.path.getmtime(CACHE)>os.path.getmtime(EXE):
    insns=pickle.load(open(CACHE,'rb'))
else:
    insns=build()
