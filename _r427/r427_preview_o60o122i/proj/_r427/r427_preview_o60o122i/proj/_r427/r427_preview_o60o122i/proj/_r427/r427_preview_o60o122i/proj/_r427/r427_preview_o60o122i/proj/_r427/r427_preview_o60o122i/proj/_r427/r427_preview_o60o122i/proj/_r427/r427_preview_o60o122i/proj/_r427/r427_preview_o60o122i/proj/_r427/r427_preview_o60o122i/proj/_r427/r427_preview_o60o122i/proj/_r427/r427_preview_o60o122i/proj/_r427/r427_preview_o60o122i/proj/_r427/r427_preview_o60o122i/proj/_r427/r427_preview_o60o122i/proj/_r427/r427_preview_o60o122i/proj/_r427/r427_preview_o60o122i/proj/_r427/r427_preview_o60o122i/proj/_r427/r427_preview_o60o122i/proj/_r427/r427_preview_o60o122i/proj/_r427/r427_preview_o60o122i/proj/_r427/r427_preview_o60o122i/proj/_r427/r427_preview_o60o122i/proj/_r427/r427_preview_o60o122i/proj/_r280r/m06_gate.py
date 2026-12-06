from common import *
def dump(a0,a1,label):
    print("== %s [%#x,%#x] =="%(label,a0,a1))
    for a,b,m,o in rows:
        if a0<=a<=a1: print("   %#x %-12s %-7s %s"%(a,b,m,o))
dump(0x52db00,0x52db60,"gate A/B region")
dump(0x52dcc0,0x52dd40,"case dispatch + case-1")
dump(0x52dc30,0x52dc50,"bit1 clear site 0x52dc3b")
print()
print("== function start of 0x6bc033 candidate: 40 insns before ==")
st=0x6bc033
i=IDX[st]
for j in range(max(0,i-12),i+6): print("   %#x %-12s %-7s %s"%(rows[j][0],rows[j][1],rows[j][2],rows[j][3]))
