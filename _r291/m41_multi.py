import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== 0x5b6ff0..0x5b7160 (MultiplayerGame house creation) ===")
for a,sz,mn,op in dis(0x5b6fe0,0x180):
    print("  %08x %-26s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
