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
print("=== 0xa8da74 area raw dwords ===")
for g in range(0xa8da74,0xa8da94,4):
    print("  %08x = %08x  sec=%s"%(g, d32(g) if d32(g) is not None else -1, sec_of(g)))
print()
print("=== who writes vptr to 0xa8da74 (mov [0xa8da74], imm) ===")
for a in ks:
    mn,op=INS[a]
    if mn=='mov' and op.startswith('dword ptr [0xa8da74]'):
        print("   %08x %s"%(a,op))
print()
print("=== 0x4704d0 ctx (container init site) ===")
i=bisect.bisect_left(ks,0x4704b0)
for k in ks[i:i+26]: print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
