import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== 1 setter 0x7018c0 (writes param1 into [ecx+0x21c]) ===")
for a,sz,mn,op in dis(0x7018c0,0x30):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 2 callers of 0x7018c0 and what they pass ===")
for a,sz,mn,op in dis(0x701880,0x40):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
TSV='_r281_lead/insn.tsv'
callers=[];INS={};TGT=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3])
    if f[2]=='call' and f[3].strip()=='0x7018c0': callers.append(a)
print("  direct callers of 0x7018c0: n=%d %s"%(len(callers),["%08x"%c for c in callers][:12]))
import bisect
addrs=sorted(INS)
for c in callers[:6]:
    print("  --- context of %08x ---"%c)
    lo=c-0x30
    for x in range(lo,c+8):
        if x in INS:
            m=" <<<" if x==c else ""
            print("     %08x %-8s %s%s"%(x,INS[x][0],INS[x][1],m))
print("=== 3 TechnoClass ctor 0x6f4500: +0x21c write and vptrs ===")
for a,sz,mn,op in dis(0x6f4600,0x30):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 4 fn containing 0x6f2cd5: start + vptr writes ===")
n=0
for a,sz,mn,op in dis(0x6f2b40,0x120):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if n>50: break
