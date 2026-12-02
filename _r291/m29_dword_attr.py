import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
EXCL=['0x15ff4','0x1602a','0x16052','0x16054','0x16058','0x1605c','0x56f4','0x5798','0x57e0',
      '0x565c','0x5660','0x5664','0x5668','0x1ec]','0x1ed]','0x1ee]','0x1ef]']
def fnbody(fn):
    i=bisect.bisect_left(ks,fn); b=[]
    for k in ks[i:]:
        b.append(k)
        if INS[k][0]=='ret': break
    return b
print("=== dword +0x1ec writers: do they touch HouseClass-exclusive offsets? ===")
for fn,site in ((0x5f7090,0x5f7134),(0x5f8110,0x5f8bea),(0x5f9070,0x5f92b5),
                (0x610950,0x6112ec),(0x665650,0x665916),(0x6691e0,0x669805),(0x6f2b40,0x6f2cd5)):
    b=fnbody(fn); txt=' ; '.join(INS[k][1] for k in b)
    hits=[e for e in EXCL if e in txt]
    print("  fn %08x len=%-5d exclusive=%s"%(fn,len(b),hits if hits else 'NONE'))
print()
print("=== allocation size in front of these fns (search callers for push imm before call) ===")
import re
for fn in (0x5f7090,0x5f8110,0x5f9070,0x610950,0x665650,0x6691e0,0x6f2b40):
    cals=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x%x'%fn]
    near=[]
    for c in cals[:4]:
        i=bisect.bisect_left(ks,c)
        prev=[ (k,INS[k][1]) for k in ks[max(0,i-8):i] if INS[k][0]=='push']
        near.append((hex(c),prev[-2:]))
    print("  fn %08x callers=%d %s"%(fn,len(cals),near))
