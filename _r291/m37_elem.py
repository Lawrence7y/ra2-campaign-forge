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
print("=== 0x5c6120 (called with ecx=0xa8da74 many times) ===")
for a,sz,mn,op in dis(0x5c6120,0x30):
    line="%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)
    if '],0x7' in op:
        v=int(op.split(',')[1].strip(),16); n=tn(v)
        if n: line+="   <-- RTTI "+n
    print(line)
print()
print("=== elements: allocated where? search push 0x.. before call 0x7c8e17 near 0x5c6120 caller 0x5b56c4 / inserts ===")
print("=== 0x5b712b ctx: mov ecx,0xa8da74 ; call [edx+8] (Add) ===")
i=bisect.bisect_left(ks,0x5b7110)
for k in ks[i:i+16]: print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
print()
print("=== RTTI of the element: check 0x5b7100 area for vptr const or alloc size ===")
for a,sz,mn,op in dis(0x5b70f0,0x50):
    line="%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)
    if '],0x7' in op:
        v=int(op.split(',')[1].strip(),16); n=tn(v)
        if n: line+="   <-- RTTI "+n
    print(line)
