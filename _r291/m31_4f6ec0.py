import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
print("=== 0x4f6ec0 body (called in both loops) ===")
i=bisect.bisect_left(ks,0x4f6ec0); b=[]
for k in ks[i:]:
    b.append(k)
    if INS[k][0]=='ret': break
print("  len=%d end=%08x"%(len(b),b[-1]))
for k in b[:60]:
    print("   %08x %-26s %s %s"%(k," ".join("%02x"%x for x in rd(k,8)),INS[k][0],INS[k][1]))
print()
print("=== does it write any field of ecx/this? ===")
for k in b:
    mn,op=INS[k]
    if mn=='mov' and ', ' in op and op.split(',')[0].rstrip().startswith(('byte ptr [ec','dword ptr [ec','word ptr [ec')):
        print("   %08x %s"%(k,op))
