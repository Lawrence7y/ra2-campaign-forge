import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== 0x50b730 full body ===")
for a,sz,mn,op in dis(0x50b730,0x30):
    print("  %08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
cal=[a for a in ks if INS[a][0]=='call' and INS[a][1] in ('0x50b730','0x50b6f0')]
c730=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x50b730']
print("callers 0x50b730 n=%d : %s"%(len(c730),' '.join('%x'%a for a in c730)))
print()
print("=== 0x689e90: full up to ret, showing 0xa83d4c path ===")
i=bisect.bisect_left(ks,0x689e90)
n=0
for k in ks[i:]:
    print("  %08x %s %s"%(k,INS[k][0],INS[k][1])); n+=1
    if INS[k][0]=='ret' or n>70: break
