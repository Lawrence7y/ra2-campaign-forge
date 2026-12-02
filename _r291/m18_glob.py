import sys, struct, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def dst(op):
    return op.split(',')[0].strip() if ',' in op else ''
for g in ('0xa8da78','0xa8da80','0xa8da84','0xa8b274','0xa8b29c','0xa8b2bc','0xa8b25c','0xa83c9c','0xa8b230'):
    wr=[a for a in ks if INS[a][0]=='mov' and dst(INS[a][1]).endswith('['+g+']')]
    print("%s writes=%d: %s" % (g,len(wr),' '.join('%x:%s'%(a,INS[a][1].split(',')[-1].strip()) for a in wr[:14])))
print()
print("=== does anything write 0xa8da78 indirectly (mov [reg], imm with reg loaded from lea)? probe: push 0xa8da78 ===")
print("  push 0xa8da78:", [hex(a) for a in ks if INS[a][0]=='push' and INS[a][1]=='0xa8da78'][:10])
print("  lea .., 0xa8da78:", [hex(a) for a in ks if INS[a][0]=='lea' and INS[a][1].endswith('0xa8da78')][:10])
print()
print("=== 0x665650 zero-block check: value of ebp before 0x665916 ===")
i=bisect.bisect_left(ks,0x6658e0)
for k in ks[i:i+30]:
    print("  %08x %s %s"%(k,INS[k][0],INS[k][1]))
