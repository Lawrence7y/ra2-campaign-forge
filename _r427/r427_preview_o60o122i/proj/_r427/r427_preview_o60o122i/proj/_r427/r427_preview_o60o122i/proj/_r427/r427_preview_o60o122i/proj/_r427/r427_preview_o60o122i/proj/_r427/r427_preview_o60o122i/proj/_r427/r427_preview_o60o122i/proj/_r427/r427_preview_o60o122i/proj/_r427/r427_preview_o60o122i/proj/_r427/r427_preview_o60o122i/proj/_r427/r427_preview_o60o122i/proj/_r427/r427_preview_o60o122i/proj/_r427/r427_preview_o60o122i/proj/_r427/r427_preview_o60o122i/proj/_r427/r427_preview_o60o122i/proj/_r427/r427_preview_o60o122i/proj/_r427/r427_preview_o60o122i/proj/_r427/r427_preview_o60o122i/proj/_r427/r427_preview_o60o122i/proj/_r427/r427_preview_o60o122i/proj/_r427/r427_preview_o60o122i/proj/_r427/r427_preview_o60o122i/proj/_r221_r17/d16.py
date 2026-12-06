import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def r_of(yv,m,C):
    tab=A if (yv&3)==0 else B
    base=tab[m]+1
    return (365*yv+((yv-1)>>2)+base-C)%7
def wd0(y,m):
    return (datetime.date(y,m,1).weekday()+1)%7
for lo,hi in ((1901,2100),(1900,2100)):
    ds={}; 
    for yy in range(lo,hi):
        yv=yy-1900
        for m in range(1,13):
            k=(r_of(yv,m,0x63db)-wd0(yy,m))%7
            ds.setdefault(k,[]).append((yy,m))
    print(lo,hi,{k:len(v) for k,v in ds.items()}, {k:v[:3] for k,v in ds.items()})
