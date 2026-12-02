import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def ctx(a,b=12,af=14,label=''):
    print("--- %s @ %08x" % (label,a))
    i=bisect.bisect_left(ks,a)
    for k in ks[max(0,i-b):i+af]:
        print("  %s %08x %s %s" % (('>>' if k==a else '  '),k,INS[k][0],INS[k][1]))
ctx(0x500bdd,14,12,'+0x1ed writer 0x500bdd')
ctx(0x50a5f4,10,16,'+0x1ec clear 0x50a5f4')
ctx(0x64c9f4,10,12,'+0x1ec clear 0x64c9f4')
ctx(0x50b730,0,10,'0x50b730 sibling of 0x50b6f0')
