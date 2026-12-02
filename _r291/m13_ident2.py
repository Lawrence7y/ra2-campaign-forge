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
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
def cs(va,n=64):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== 0x5295f0 body (bool reader?) 0x70 bytes ===")
for a,sz,mn,op in dis(0x5295f0,0x70):
    line="%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)
    if op.startswith('0x'):
        try:
            n=cs(int(op,16),20)
            if n and n.isprintable(): line+="   ; %r"%n
        except Exception: pass
    print(line)
print()
print("=== 0x5276d0 body first 0x30 (int reader) ===")
for a,sz,mn,op in dis(0x5276d0,0x30):
    print("%08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== RTTI probe: 0x50a5c0 / 0x4f7870 / 0x50a400 area vtable consts ===")
for f in (0x50a5c0,0x4f7870,0x4f9b70,0x500b40):
    outs=[]
    for a,sz,mn,op in dis(f,0x200):
        if mn=='mov' and op.startswith('dword ptr [') and '],0x7' in op:
            try: v=int(op.split(',')[1].strip(),16)
            except: continue
            n=tn(v)
            if n: outs.append((hex(a),hex(v),n))
    print("  %08x -> %s"%(f,outs[:4]))
