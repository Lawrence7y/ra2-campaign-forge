import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
KNOWN=sorted(set([0x410260,0x410300,0x410310,0x4c9150,0x410450,0x4103e0,0x4105a0,0x410c30,0x410470,
 0x410480,0x410be0,0x410410,0x410490,0x4104a0,0x4104b0,0x410440,0x4104c0,0x4104f0,0x410520,
 0x410530,0x410540,0x410570,0x410c20,0x410a60,0x410b90,0x4101f0,0x410800]))
def body(fn, maxlen=0x400):
    b=rd(fn,maxlen); out=[]
    nx=[k for k in KNOWN if k>fn]
    hard=nx[0] if nx else fn+maxlen
    for i in M.disasm(b,fn):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            # check padding
            after=i.address+i.size
            pad=rd(after,4)
            if pad and all(x==0x90 or x==0x00 or x==0xcc for x in pad): break
            if after>=hard: break
        if i.address+i.size>=hard: break
    return out
for fn in [0x410c30,0x410be0,0x4105a0,0x410410,0x410c20,0x410a60,0x410b90]:
    ins=body(fn)
    print(f"\n########## {fn:#x}  ({len(ins)} insns, end={ins[-1].address+ins[-1].size:#x})")
    for i in ins:
        print(f"  {i.address:#x} {i.bytes.hex():18s} {i.mnemonic} {i.op_str}")
