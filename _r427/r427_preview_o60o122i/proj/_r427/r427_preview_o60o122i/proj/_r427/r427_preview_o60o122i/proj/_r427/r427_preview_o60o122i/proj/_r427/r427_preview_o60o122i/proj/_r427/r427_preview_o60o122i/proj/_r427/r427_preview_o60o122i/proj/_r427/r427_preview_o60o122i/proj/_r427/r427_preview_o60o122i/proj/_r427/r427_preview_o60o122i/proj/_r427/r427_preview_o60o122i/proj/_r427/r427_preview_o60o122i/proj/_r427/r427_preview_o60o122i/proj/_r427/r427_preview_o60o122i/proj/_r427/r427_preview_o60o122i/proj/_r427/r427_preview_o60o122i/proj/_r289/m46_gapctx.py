import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis
for site,g in ((0x445265,0x5704),(0x4449fd,0x108),(0x446402,0x258),(0x4405ec,0xe54),(0x7398de,0x5750)):
    print("=== %08x -> +0x%x"%(site,g))
    for a,sz,mn,op in dis(site-0x14,0x40):
        mark=" <<<" if a==site else ""
        print("   %08x %-22s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
