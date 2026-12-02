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
def cs(va,n=90):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== literals ===")
for va in (0x824e28,0xa8d5f8,0x8b41fc,0x8b4204,0xa8b238):
    print("  %08x sec=%s : %r" % (va, sec_of(va), cs(va) if sec_of(va)!='.data' or True else ''))
print()
print("=== 0x500b40 prologue: which vptr / RTTI ===")
for a,sz,mn,op in dis(0x500b40,0xA0):
    line="%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op)
    try:
        tail=op.split(',')[-1].strip()
        if tail.startswith('0x'):
            v=int(tail,16); n=tn(v)
            if n: line+="   <-- RTTI "+n
    except Exception: pass
    print(line)
print()
print("=== 0x5295f0 first 0x30 ===")
for a,sz,mn,op in dis(0x5295f0,0x30):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x50b6f0 callers: total count + immediate-op context histogram ===")
cal=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x50b6f0']
cal2=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x50b730']
print("  call 0x50b6f0 sites:",len(cal), " call 0x50b730:",len(cal2))
print("  0x50b730 sites:", ' '.join('%x'%a for a in cal2))
print("  first 20 of 0x50b6f0:", ' '.join('%x'%a for a in cal[:20]))
