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
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [__import__('re').match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
print("=== dword writers of +0x1ec: what do they store, and whose vtable/RTTI is nearby ===")
for a,fn in ((0x5f7134,0x5f7090),(0x5f8bea,0x5f8110),(0x5f92b5,0x5f9070),
             (0x6112ec,0x610950),(0x665916,0x665650),(0x669805,0x6691e0),(0x6f2cd5,0x6f2b40)):
    i=bisect.bisect_left(ks,a)
    prev=[ (k,INS[k]) for k in ks[max(0,i-6):i+1]]
    print("  %08x in %08x :"%(a,fn))
    for k,(mn,op) in prev:
        print("     %s %08x %s %s"%('>>' if k==a else '  ',k,mn,op))
print()
print("=== RTTI/vptr consts inside those functions (first 0x120) ===")
for fn in (0x5f7090,0x5f8110,0x5f9070,0x610950,0x665650,0x6691e0,0x6f2b40):
    found=[]
    for a,sz,mn,op in dis(fn,0x140):
        if mn=='mov' and op.startswith('dword ptr [') and '],0x7' in op:
            try: v=int(op.split(',')[1].strip(),16)
            except: continue
            n=tn(v)
            if n: found.append((hex(a),hex(v),n))
    print("  %08x -> %s"%(fn,found[:3]))
