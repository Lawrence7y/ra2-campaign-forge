import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def ctx(a,b,af,label):
    print("--- %s @ %08x"%(label,a))
    i=bisect.bisect_left(ks,a)
    for k in ks[max(0,i-b):i+af]:
        print("  %s %08x %s %s"%(('>>' if k==a else '  '),k,INS[k][0],INS[k][1]))
print("=== comparisons of roster counts with immediates ===")
for g in ('0xa8da84','0xa8b274','0xa8b29c'):
    print(" %s:"%g)
    for a in ks:
        op=INS[a][1]
        if g in op and INS[a][0] in ('cmp','mov','push','lea','add','sub','inc','dec') and INS[a][0]!='mov':
            print("   %08x %s %s"%(a,INS[a][0],op))
ctx(0x685b69,16,26,'0xa8b274 writer 1')
ctx(0x6861b4,10,20,'0xa8b274 writer 2')
