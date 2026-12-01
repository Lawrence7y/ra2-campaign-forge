import re
NEW='_r281/insn2.tsv'; OLD='_r281_lead/insn.tsv'
R=[l.rstrip('\n').split('\t') for l in open(NEW)]
O=[l.rstrip('\n').split('\t') for l in open(OLD)]
res=[]
def chk(n,c,d=''):
    d=str(d); res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
# A1: desync span
seg=[r for r in O if '530ffd'<=r[0]<='531002']
print("old rows 530ffd..531002:",[(r[0],r[2],r[3]) for r in seg])
chk("A1 old desync = 5 pseudo-insns 530ffd..531002",len(seg)==5,len(seg))
chk("A2 resync at 0x531003 in both",[r for r in O if r[0]=='531003'][0][2]=='add' and [r for r in R if r[0]=='531003'][0][2]=='add','')
# A3: indirect calls inside loader
L=[r for r in R if '530460'<=r[0]<='53129f']
ind=[r for r in L if r[2]=='call' and r[3].startswith('dword ptr')]
chk("A3 loader indirect calls == 25",len(ind)==25,len(ind))
from collections import Counter
print("   kinds:",Counter(r[3] for r in ind))
# A4: release-then-rebuild 4 sites
reb=[]
for k in range(len(L)-6):
    a,b,m,o=L[k]
    if m=='mov' and o.startswith('ecx, dword ptr [0x8'):
        nx=[L[k+n][2:4] for n in range(1,7)]
        if nx[0][0]=='cmp' and nx[1][0]=='je' and nx[2][0]=='mov' and nx[3][0]=='push' and nx[4][0]=='call':
            reb.append((a,o,L[k+4][0]))
chk("A4 four release-then-rebuild sites",len(reb)==4,[x[0] for x in reb])
print("   sites:",[(a,o,c) for a,o,c in reb])
chk("A5 those call sites are 53050d/53054d/53058d/5305c9",[c for a,o,c in reb]==['53050d','53054d','53058d','5305c9'],[c for a,o,c in reb])
chk("A6 no 0x7c8b3d call inside loader",not any(r[2]=='call' and r[3]=='0x7c8b3d' for r in L),'')
# A7: 0x406d40 is called from inside shutdown fn
S=[r for r in R if '6be176'<=r[0]<='6bec44']
chk("A7 shutdown fn calls 0x406d40",[(r[0]) for r in S if r[2]=='call' and r[3]=='0x406d40']==['6bec33'],[(r[0],r[3]) for r in S if r[2]=='call' and r[3]=='0x406d40'])
chk("A8 0x406d40 tail reaches 0x406da0 (release 0x87e738)",any(r[0]=='406da0' for r in R),'')
# A9: 0x884e08 no rebuild inside window
chk("A9 0x884e08 no store of eax inside shutdown window",not any(r[0]>='6be176' and r[0]<='6bec44' and r[3]=='dword ptr [0x884e08], eax' for r in R),'')
chk("A10 0x884e08 rebuild at 0x534b05 outside window",any(r[0]=='534b05' and r[3]=='dword ptr [0x884e08], eax' for r in R),'')
# A11: 6be8be path
T=[(r[0],r[2],r[3]) for r in R if '6be8b8'<=r[0]<='6be90d']
print("   drain window call count:",sum(1 for a,m,o in T if m=='call'))
chk("A11 drain window 29 insns",len(T)==29,len(T))
f=sum(1 for n,c in res if not c)
print(f"\nTOTAL {len(res)} PASS {len(res)-f} FAIL {f}")
