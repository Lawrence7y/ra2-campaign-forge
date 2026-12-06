import sys,datetime; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
from lib_r220 import *
A=[dword(0x87d57c+4*k) for k in range(13)]; B=[dword(0x87d5b0+4*k) for k in range(13)]
A=[x-2**32 if x>=2**31 else x for x in A]; B=[x-2**32 if x>=2**31 else x for x in B]
def trunc7(v):
    q=abs(v)//7
    if v<0:q=-q
    return v-q*7
bad=[];neg=[]
for yy in range(1901,2100):
    y=yy-1900
    for m in range(1,13):
        tab=A if (y&3)==0 else B
        base1=tab[m]+1
        v=365*y+((y-1)>>2)+base1-0x63db
        r=trunc7(v)
        wd=(datetime.date(yy,m,1).weekday()+1)%7
        if v<=0: neg.append(yy)
        if r!=wd: bad.append((yy,m,r,wd,v))
print('neg years:',sorted(set(neg))[:5],'...',sorted(set(neg))[-3:] if neg else None)
print('mismatch count',len(bad),'first',bad[:6])
print('mismatch years range', sorted(set(b[0] for b in bad))[:5], sorted(set(b[0] for b in bad))[-5:])
# fix A6 byte len
print('bytes@0x7d51c4 len7', bytes_at(0x7d51c4,7).hex(), 'len8', bytes_at(0x7d51c4,8).hex())
print('bytes@0x7d51b1 len6', bytes_at(0x7d51b1,6).hex())
