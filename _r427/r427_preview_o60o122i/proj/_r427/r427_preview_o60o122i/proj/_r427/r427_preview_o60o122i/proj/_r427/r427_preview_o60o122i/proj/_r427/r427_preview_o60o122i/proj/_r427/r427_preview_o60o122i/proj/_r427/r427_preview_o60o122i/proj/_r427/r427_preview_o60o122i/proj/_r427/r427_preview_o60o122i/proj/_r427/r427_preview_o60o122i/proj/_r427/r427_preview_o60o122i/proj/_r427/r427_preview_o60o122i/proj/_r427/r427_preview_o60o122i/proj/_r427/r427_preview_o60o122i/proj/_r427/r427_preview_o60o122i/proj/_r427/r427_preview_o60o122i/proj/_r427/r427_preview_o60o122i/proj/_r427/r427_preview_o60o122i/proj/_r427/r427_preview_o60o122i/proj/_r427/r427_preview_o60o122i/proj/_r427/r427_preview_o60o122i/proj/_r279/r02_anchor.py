import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
print("=== ATC vtable 0x7e2000 27 slots ===")
for k in range(27):
    a=0x7e2000+4*k; v=u32(a)
    head=rd(v,8)
    print(f"slot{k:2d} off={4*k:#04x} fn={v:#x} bytes={head.hex() if head else None}")
print("\n=== AC vtable 0x7e1f50 24 slots ===")
for k in range(24):
    a=0x7e1f50+4*k; v=u32(a); head=rd(v,8)
    print(f"slot{k:2d} off={4*k:#04x} fn={v:#x} bytes={head.hex() if head else None}")
print("\n=== 0x530460 pushes of imm (str refs) ===")
# linear scan of 0x530460 for push imm32 pointing into .rdata/.data data
import re
seen=[]
for i in dis(0x530460,0x600,True):
    if i.mnemonic=='push' and i.op_str.startswith('0x'):
        imm=int(i.op_str,16)
        s=rd(imm,40)
        if s and 0x20<=s[0]<0x7f:
            t=s.split(b'\0')[0].decode('latin1')
            seen.append((i.address,imm,t))
for a,imm,t in seen: print(f"{a:#x} push {imm:#x} {t!r}")
