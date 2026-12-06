import sys, pickle, time, os
sys.path.insert(0,'_r279')
import n_util
from n_util import rd, EXE
import capstone
T0,T1=0x401000,0x401000+0x3df38d
CACHE='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.pkl'
MD=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail=False
MD.skipdata=True
t=time.time(); out=[]; va=T0; step=0x10000
while va<T1:
    n=min(step,T1-va); b=rd(va,n)
    if b:
        for i in MD.disasm(b,va):
            out.append((i.address,i.bytes,i.mnemonic,i.op_str))
    va+=n
print('built %d in %.1fs'%(len(out),time.time()-t))
with open(CACHE,'wb') as f: pickle.dump(out,f,protocol=4)
print('cache bytes', os.path.getsize(CACHE))
