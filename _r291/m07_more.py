import sys, struct, bisect, re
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
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== 0x7b5400 ===")
for a,sz,mn,op in dis(0x7b5400,0x60):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x69a310 first 0x40 + RTTI of 0xa8b238? ===")
for a,sz,mn,op in dis(0x69a310,0x40):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== identify 0x4f7870 / 0x50a5c0 / 0x64c380 / 0x500b40 by first vptr written ===")
for f in (0x4f7870,0x50a5c0,0x64c380,0x500b40,0x50b730,0x50e010,0x50c210):
    outs=[]
    for a,sz,mn,op in dis(f,0x140):
        if mn=='mov' and op.startswith('dword ptr [') and op.endswith(']') and sec_of(int(op.split(',')[1].strip(),16) or 0):
            try:
                v=int(op.split(',')[1].strip(),16)
            except: continue
            n=tn(v)
            if n: outs.append((a,v,n))
    print("  %08x: %s" % (f, outs[:3]))
print()
print("=== 0xa8b238 neighbours: which global pairs with 0xa8b23c/0xa8b230 ===")
for g in (0xa8b22c,0xa8b230,0xa8b234,0xa8b238,0xa8b23c,0xa8b240):
    hits=[a for a in ks if ('0x%x'%g) in INS[a][1]]
    print("  %08x mentions=%d" % (g,len(hits)))
