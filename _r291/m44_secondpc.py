import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== 0x5012b0..0x501350 : second PlayerControl read ===")
i=bisect.bisect_left(ks,0x5012a0)
for k in ks[i:i+60]: print("   %08x %s %s"%(k,INS[k][0],INS[k][1]))
