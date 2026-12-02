import sys, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
fn=fent(0x5012ec)
print("enclosing direct-call target of 0x5012ec:",hex(fn))
i=bisect.bisect_left(ks,fn); body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
print("  body insns=%d end=%08x"%(len(body),body[-1]))
lits=[]
for k in body:
    if INS[k][0]=='push' and INS[k][1].startswith('0x8'):
        v=int(INS[k][1],16); s=cs(v,40)
        if s and s[0].isalpha(): lits.append((hex(k),s[:34]))
print("  string literals in function:")
for l in lits: print("   ",l)
print()
print("  writers used: 0x5275c0 count=%d, 0x529560 count=%d, 0x528660 count=%d" % (
    len([a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x5275c0']),
    len([a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x529560']),
    len([a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x528660'])))
print()
print("  callers of this function:")
print("   ",[hex(a) for a in ks if INS[a][0]=='call' and INS[a][1]=='0x%x'%fn])
print()
print("=== 0x528660 body first 0x18 (bool/int writer?) ===")
for a,sz,mn,op in dis(0x528660,0x18):
    print("   %08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
