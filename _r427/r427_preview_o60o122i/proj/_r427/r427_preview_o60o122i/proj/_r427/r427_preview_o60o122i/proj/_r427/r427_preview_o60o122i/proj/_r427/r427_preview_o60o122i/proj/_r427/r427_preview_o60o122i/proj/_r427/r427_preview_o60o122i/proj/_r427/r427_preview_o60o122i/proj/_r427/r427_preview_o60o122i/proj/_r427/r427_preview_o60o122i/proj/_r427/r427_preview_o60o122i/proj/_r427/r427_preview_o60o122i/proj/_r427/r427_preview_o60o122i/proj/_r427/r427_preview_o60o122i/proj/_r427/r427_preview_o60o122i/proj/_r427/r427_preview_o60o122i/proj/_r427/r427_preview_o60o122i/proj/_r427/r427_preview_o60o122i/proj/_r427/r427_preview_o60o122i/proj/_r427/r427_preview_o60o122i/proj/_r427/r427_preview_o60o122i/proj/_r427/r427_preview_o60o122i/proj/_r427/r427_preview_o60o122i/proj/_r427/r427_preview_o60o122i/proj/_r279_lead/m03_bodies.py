import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
def dump(fn,maxn,label):
    print(f"\n##### {fn:#x} {label}")
    for i in M.disasm(rd(fn,maxn),fn):
        print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
        if i.mnemonic.startswith('ret'): break
dump(0x4104c0,0x40,'slot18 GetCoords?')
dump(0x4104f0,0x40,'slot19')
dump(0x410540,0x40,'slot22')
dump(0x4103e0,0x40,'slot7 GetSizeMax')
dump(0x410440,0x10,'slot17')
dump(0x410260,0x90,'slot0 QueryInterface')
dump(0x4a1db0,0x40,'stream string')
dump(0x4a1d50,0x30,'stream int')
dump(0x4a1ca0,0x30,'stream bool')
