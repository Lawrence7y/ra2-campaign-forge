import sys,struct
sys.path.insert(0,'_r293')
from lib293 import Strings
S=Strings()
def dump(lo,hi,step=1):
    a=lo
    out=[]
    while a<hi:
        t=S.cstr(a,minlen=1)
        if t is not None:
            off=a
            while True:
                o=S.off(a)
                e=S.data.find(b'\x00',o)
                n=a+(e-o)
                out.append((a,t))
                a=n+1
                break
        else:
            a+=1
    return out
print("=== .rdata 0x829e90..0x829ff0 ===")
for a,t in dump(0x829e90,0x829ff0): print("  %x %r"%(a,t))
print("=== 0x820dc0..0x820df0 ===")
for a,t in dump(0x820dc0,0x820df0): print("  %x %r"%(a,t))
print("=== 0x83d540..0x83d580 ===")
for a,t in dump(0x83d540,0x83d580): print("  %x %r"%(a,t))
print("=== 0x83d600..0x83d680 ===")
for a,t in dump(0x83d600,0x83d680): print("  %x %r"%(a,t))
