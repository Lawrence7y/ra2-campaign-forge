import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
fns=[0x410300,0x410310,0x410450,0x4103e0,0x410470,0x410480,0x410490,0x4104a0,0x4104b0,0x410440,0x4104c0,0x4104f0,0x410520,0x410530,0x410540,0x410570]
for f in fns:
    print(f"\n--- {f:#x} ---")
    for i in dis(f,0x40,True)[:18]:
        print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
