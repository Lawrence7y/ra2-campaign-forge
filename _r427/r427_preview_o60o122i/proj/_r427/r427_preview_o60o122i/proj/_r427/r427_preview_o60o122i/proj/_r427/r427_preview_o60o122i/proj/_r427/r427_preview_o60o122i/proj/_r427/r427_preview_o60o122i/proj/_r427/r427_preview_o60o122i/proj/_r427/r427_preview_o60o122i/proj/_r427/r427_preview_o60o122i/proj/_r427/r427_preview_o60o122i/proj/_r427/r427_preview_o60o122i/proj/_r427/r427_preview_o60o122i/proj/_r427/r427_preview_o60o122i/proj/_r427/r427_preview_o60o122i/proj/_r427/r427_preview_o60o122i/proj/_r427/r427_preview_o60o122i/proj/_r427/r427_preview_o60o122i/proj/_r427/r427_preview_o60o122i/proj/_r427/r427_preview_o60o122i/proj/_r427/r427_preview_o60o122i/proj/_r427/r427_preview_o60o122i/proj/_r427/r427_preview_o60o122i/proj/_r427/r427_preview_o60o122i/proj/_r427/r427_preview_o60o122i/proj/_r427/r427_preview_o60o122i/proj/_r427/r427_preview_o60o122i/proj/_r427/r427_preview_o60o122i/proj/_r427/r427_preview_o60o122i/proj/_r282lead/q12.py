import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
def cstr(va,maxn=160):
    b=rd(va,maxn) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')
for va in (0x81d4f8,0x81d58c): print(" str 0x%x = %r"%(va,cstr(va)))
print("\n== 0x48cd91 path ==")
for i in dis(0x48cd91,0x40): print("  %x %-8s %s"%(i.address,i.mnemonic,i.op_str))
print("\n== 0x48cfc6 path ==")
for i in dis(0x48cfc6,0x60): print("  %x %-8s %s"%(i.address,i.mnemonic,i.op_str))
print("\n== 0x48cce4 path (first 24) ==")
for i in dis(0x48cce4,0x50): print("  %x %-8s %s"%(i.address,i.mnemonic,i.op_str))
