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
print("=== 1 0x4f54a0 vptr constant writes (HouseClass ctor?) ===")
n=0
for a,sz,mn,op in dis(0x4f54a0,0x1200):
    m=re.search(r'dword ptr \[[a-z]+(?:\s*\+\s*0x[0-9a-f]+)?\], (0x7[0-9a-f]{5})$',op)
    if m and mn=='mov':
        v=int(m.group(1),16); print("   %08x %-40s -> %s"%(a,op,tn(v)))
    n+=1
    if mn=='ret' and n>40: print("   [first ret at %08x, insn %d]"%(a,n)); break
print("=== 2 HouseClass vt candidates 0x7ea7f4 / 0x7ea80c / 0x7ea834 slots+written anywhere? ===")
for v in (0x7ea7f4,0x7ea80c,0x7ea834,0x7ea874,0x7ea87c):
    print("  %08x %s"%(v,tn(v)))
TSV='_r281_lead/insn.tsv'
rows=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    if ', 0x7ea7f4' in f[3] or ', 0x7ea80c' in f[3]: rows.append((int(f[0],16),f[2],f[3]))
print("  sites writing 0x7ea7f4/0x7ea80c:",["%08x %s"%(a,op) for a,mn,op in rows][:10])
print("=== 3 0xa83d4c section/raw ===")
print("  sec=%s r2o=%s raw=%r"%(sec_of(0xa83d4c),r2o(0xa83d4c),rd(0xa83d4c,4)))
print("=== 4 null-guard test: among the 146 pairs, is [X+0x21c] tested for zero before use? ===")
INS={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); INS[int(f[0],16)]=(f[2],f[3])
addrs=sorted(INS)
import bisect
pairs=[]
for a,(mn,op) in INS.items():
    if mn=='mov' and op.startswith('ecx, dword ptr [') and '+ 0x21c]' in op:
        for d in range(1,9):
            if a+d in INS:
                nm,no=INS[a+d]
                if nm=='call' and no.strip()=='0x50b6f0': pairs.append(a); break
                if nm in ('call','ret'): break
guarded=0; unguarded=0; gsites=[]
for a in pairs:
    found=False
    for d in range(1,13):
        i=bisect.bisect_left(addrs,a)-1
        pass
    # look back 8 insns for test/cmp on the same base register
    cur=a; back=[]
    for _ in range(8):
        i=bisect.bisect_left(addrs,cur)-1
        if i<0: break
        p=addrs[i]; back.append((p,INS[p])); cur=p
    base_reg=INS[a][1][5:].split(' ')[0]  # e.g. 'dword'
    # base register name from operand
    m=re.search(r'\[(e[a-d]x|esi|edi|ebx|ebp)',INS[a][1])
    br=m.group(1) if m else None
    ok=False
    for p,(nm,no) in back:
        if nm in ('test','cmp') and re.match(r'^(dword ptr \[|'+br+r',)',no) and ('+ 0x21c]' in no):
            ok=True; break
        if nm=='mov' and no.startswith(br+','): break
    if ok: guarded+=1; gsites.append(a)
    else: unguarded+=1
print("   pairs=%d guarded_by_test_on_same_field=%d unguarded=%d"%(len(pairs),guarded,unguarded))
print("   guarded sites:",["%08x"%x for x in gsites][:10])
print("=== 5 does 0x50b6f0 have any null guard internally? first 10 insns ===")
for a,sz,mn,op in dis(0x50b6f0,0x30):
    print("   %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
