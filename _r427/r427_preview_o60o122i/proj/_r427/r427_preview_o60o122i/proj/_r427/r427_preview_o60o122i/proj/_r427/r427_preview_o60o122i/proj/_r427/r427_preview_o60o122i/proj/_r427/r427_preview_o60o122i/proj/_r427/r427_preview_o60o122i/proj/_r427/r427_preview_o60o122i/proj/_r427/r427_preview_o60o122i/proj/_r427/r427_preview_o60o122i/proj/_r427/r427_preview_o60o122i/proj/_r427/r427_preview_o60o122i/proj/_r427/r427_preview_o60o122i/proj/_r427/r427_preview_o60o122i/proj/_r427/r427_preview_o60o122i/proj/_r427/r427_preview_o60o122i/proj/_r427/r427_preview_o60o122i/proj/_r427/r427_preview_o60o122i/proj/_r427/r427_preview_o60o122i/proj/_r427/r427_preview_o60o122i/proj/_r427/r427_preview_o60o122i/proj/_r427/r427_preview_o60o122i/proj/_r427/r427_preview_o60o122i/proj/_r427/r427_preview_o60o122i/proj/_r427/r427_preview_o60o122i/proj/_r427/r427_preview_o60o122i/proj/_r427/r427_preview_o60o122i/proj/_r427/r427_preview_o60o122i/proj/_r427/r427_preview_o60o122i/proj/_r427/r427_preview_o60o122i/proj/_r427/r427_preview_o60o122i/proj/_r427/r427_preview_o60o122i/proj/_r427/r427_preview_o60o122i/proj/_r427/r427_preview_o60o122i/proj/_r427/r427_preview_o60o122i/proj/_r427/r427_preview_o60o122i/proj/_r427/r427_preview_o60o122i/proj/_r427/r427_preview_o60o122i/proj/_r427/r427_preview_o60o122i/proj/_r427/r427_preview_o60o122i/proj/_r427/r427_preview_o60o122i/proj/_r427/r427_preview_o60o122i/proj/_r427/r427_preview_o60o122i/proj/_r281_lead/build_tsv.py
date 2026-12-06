import sys, time, os
sys.path.insert(0,'_r279')
from n_util import rd
import capstone
T0,T1=0x401000,0x401000+0x3df38d
OUT='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
MD=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MD.detail=False; MD.skipdata=True
t=time.time(); n=0; va=T0
with open(OUT,'w') as f:
    while va<T1:
        m=min(0x10000,T1-va); b=rd(va,m)
        if b:
            for i in MD.disasm(b,va):
                f.write('%x\t%s\t%s\t%s\n'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); n+=1
        va+=m
print('lines',n,'secs %.1f'%(time.time()-t),'bytes',os.path.getsize(OUT))
