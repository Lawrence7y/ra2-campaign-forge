import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,220); return s.split(b'\x00')[0].decode('latin1') if s else None
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== 0x735060 (house-descriptor init?) first 0x40 with RTTI ===")
for a,sz,mn,op in dis(0x735060,0x40):
    line="%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)
    print(line)
print()
print("=== who allocates the element: search for push <size> / call 0x7c8e17 before 0x735060 callers ===")
c736=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x735060']
print("  callers of 0x735060:",len(c736))
for c in c736[:6]:
    i=bisect.bisect_left(ks,c)
    print("   -- %08x"%c)
    for k in ks[max(0,i-14):i+2]: print("      %08x %s %s"%(k,INS[k][0],INS[k][1]))
print()
print("=== 0xa8b380 / 0xa8b394 / 0xa8b3ac literals ===")
for g in (0xa8b380,0xa8b394,0xa8b3ac):
    print("  %08x = %08x"%(g, d32(g) if d32(g) is not None else -1))
