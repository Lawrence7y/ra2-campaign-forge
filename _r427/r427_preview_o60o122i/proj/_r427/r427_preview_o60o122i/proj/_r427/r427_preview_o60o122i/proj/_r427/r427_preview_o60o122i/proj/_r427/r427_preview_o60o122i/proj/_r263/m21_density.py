import re,json,math
LO,HI=0x812000,0xb79be4          # .data virtual extent
immre=re.compile(r'0x([0-9a-f]{4,8})\b')
linepat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
refs=set()
for ln in open('/tmp/text_r262_a.txt','r',errors='replace'):
    m=linepat.match(ln)
    if not m: continue
    for mm in immre.finditer(m.group(3)):
        v=int(mm.group(1),16)
        if LO<=v<HI: refs.add(v)
total=(HI-LO)//4
print('distinct .data dwords referenced: %d / %d = %.4f%%'%(len(refs),total,100.0*len(refs)/total))
win=[0xabefc0+i for i in range(0,0x58,4)]
hit=[w for w in win if w in refs]
print('window slots %d, referenced %d = %.1f%%'%(len(win),len(hit),100.0*len(hit)/len(win)))
p=len(refs)/total
# binomial P(X>=19 | n=23,p)
from math import comb
tail=sum(comb(23,k)*p**k*(1-p)**(23-k) for k in range(19,24))
print('binomial P(X>=19 of 23 | p=%.5f) = %.3e  (ratio to nominal 4.52/23=%.4f)=%.0fx'
      %(p,tail,p*23,(len(hit)/len(win))/p))
# also adjacency: are the 19 referenced slots contiguous? longest run
runs=[];cur=None
for i,w in enumerate(win):
    if w in refs:
        cur=[i,i] if cur is None else [cur[0],i]
    else:
        if cur: runs.append(tuple(cur)); cur=None
if cur: runs.append(tuple(cur))
print('contiguous runs of referenced slots:',[(a,b) for a,b in runs],'=> max run',max(b-a+1 for a,b in runs))
print('holes:',[hex(win[i]) for i,w in enumerate(win) if w not in refs])
json.dump({'refs':len(refs),'total':total,'win_ref':len(hit),'p':p,'tail':tail},open('_r263/m21_density.json','w'),indent=1)
