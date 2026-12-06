import sys,datetime; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
from lib_r220 import *
A=[dword(0x87d57c+4*k) for k in range(13)]; B=[dword(0x87d5b0+4*k) for k in range(13)]
A=[x-2**32 if x>=2**31 else x for x in A]; B=[x-2**32 if x>=2**31 else x for x in B]
def trunc7(v):
    q=abs(v)//7
    if v<0:q=-q
    return v-q*7
bad=[]
for yy in range(1901,2100):
    y=yy-1900
    for m in range(1,13):
        tab=A if (y&3)==0 else B
        base1=tab[m]+1
        r=trunc7(365*y+((y-1)>>2)+base1-0x63db)
        wd=(datetime.date(yy,m,1).weekday()+1)%7
        if r!=wd: bad.append((yy,m,r,wd))
print('mismatch count',len(bad),bad[:10])
# is it the (y-1)>>2 with y=1..? check y=1999?
print('y=99:', trunc7(365*99+((98)>>2)+B[1]+1-0x63db))
print('note: (y-1)>>2 for y=0 -> -1 (arithmetic shift)')
print('y=0 (1900):', trunc7(365*0+((-1)>>2)+B[1]+1-0x63db), 'real wd', (datetime.date(1900,1,1).weekday()+1)%7)
