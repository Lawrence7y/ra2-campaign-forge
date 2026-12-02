import sys, bisect, re
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
i=bisect.bisect_left(ks,0x665650)
body=[]
for k in ks[i:]:
    body.append(k)
    if INS[k][0]=='ret': break
print("0x665650 body insns:",len(body),"end",hex(body[-1]))
print("  0x665650 zero-block field range:", [INS[k][1] for k in body if '+ 0x1ec]' in INS[k][1]], "..last", INS[body[-3]][1])
big=[k for k in body if INS[k][0]=='mov' and INS[k][1].startswith('dword ptr [esi + 0x') ]
offs=sorted(set(int(INS[k][1].split('+ 0x')[1].split(']')[0],16) for k in big))
print("  0x665650 field offsets written:", [hex(o) for o in offs][:40], "... max", hex(max(offs)))
print("  0x665650 has +0x15ff4/+0x160/+0x24c/+0x1d4?", [hex(o) for o in offs if o in (0x15ff4,0x1602a,0x24c,0x1d4,0x1dc,0x1e8,0x56f4,0x5798)])
print()
for fn in (0x5f7090,0x5f8110,0x5f9070,0x610950,0x6691e0,0x6f2b40):
    i=bisect.bisect_left(ks,fn); body=[]
    for k in ks[i:]:
        body.append(k)
        if INS[k][0]=='ret': break
    txt=' ; '.join(INS[k][1] for k in body)
    print("fn %08x len=%d  HouseClass markers: 15ff4=%s 1602a=%s 24c=%s 1d4=%s 56f4=%s vptr7ea8a0=%s"%(
        fn,len(body),'15ff4' in txt,'1602a' in txt,'+ 0x24c]' in txt,'+ 0x1d4]' in txt,'56f4' in txt,'0x7ea8a0' in txt))
