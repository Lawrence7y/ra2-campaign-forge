import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
print("=== A. 0x4f54a0 disasm aligned from 0x4f56c0 (instruction-boundary aligned) ===")
a=0x4f54c0
n=0
for x,sz,mn,op in dis(0x4f56c0,0x40):
    mark=" <<<" if x in (0x4f56e5,0x4f56eb) else ""
    print("  %08x %-24s %s %s%s"%(x," ".join("%02x"%b for b in rd(x,sz)),mn,op,mark))
    n+=1
print("=== B. function start lookup for 0x688092 by padding scan ===")
for base in range(0x687f80,0x688000,0x10):
    print("  %08x %s"%(base,rd(base,16).hex()))
