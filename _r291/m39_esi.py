import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== 0x5b714c: what is esi (the pushed element)? trace back ===")
i=bisect.bisect_left(ks,0x5b714c)
for k in ks[max(0,i-40):i+2]:
    print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
print()
print("=== enclosing function of 0x5b714c ===")
import re
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
j=bisect.bisect_right(CALLT,0x5b714c)-1
print("  nearest call target below:",hex(CALLT[j]))
i=bisect.bisect_left(ks,0x5b7000)
lits=[]
for k in ks[i:i+600]:
    if INS[k][0]=='push' and INS[k][1].startswith('0x'):
        v=int(INS[k][1],16)
        if 0x800000<=v<0x900000:
            s=cs(v,40)
            if s and any(c.isalpha() for c in s): lits.append((hex(k),s))
print("  literals nearby:",lits[:10])
