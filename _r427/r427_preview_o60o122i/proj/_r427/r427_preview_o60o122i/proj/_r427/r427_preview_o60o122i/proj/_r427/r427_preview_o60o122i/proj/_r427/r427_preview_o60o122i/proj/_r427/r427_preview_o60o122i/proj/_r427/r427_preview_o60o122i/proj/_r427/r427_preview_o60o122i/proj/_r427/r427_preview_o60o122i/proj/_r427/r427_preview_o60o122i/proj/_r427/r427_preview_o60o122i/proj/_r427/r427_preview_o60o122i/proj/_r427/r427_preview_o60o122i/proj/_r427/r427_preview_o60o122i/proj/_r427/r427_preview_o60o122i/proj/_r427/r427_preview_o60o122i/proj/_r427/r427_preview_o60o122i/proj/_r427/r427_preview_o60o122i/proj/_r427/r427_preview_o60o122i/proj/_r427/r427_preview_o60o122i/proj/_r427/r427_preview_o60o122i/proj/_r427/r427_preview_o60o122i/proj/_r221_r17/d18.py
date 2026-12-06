import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def engine(y,m,nth,wday):
    tab = A if (y&3)==0 else B
    base1 = tab[m]+1
    v = 365*y + ((y-1)>>2) + base1 - 0x63db
    r = v - (abs(v)//7)*(1 if v>=0 else -1)
    if r<0: r+=7
    ecx = base1 + 7*nth - r + wday
    if r <= wday: ecx -= 7
    if nth==5:
        nxt = tab[m+1] if m<12 else (365 if (y&3) else 366)
        if ecx > nxt: ecx -= 7
    return ecx
def yday0(y,m,d): return (datetime.date(y,m,d)-datetime.date(y,1,1)).days
ok=[];bad=[]
for yy in range(1990,2031):
    y=yy-1900
    d=datetime.date(yy,4,1)
    while d.weekday()!=6: d+=datetime.timedelta(days=1)
    g=engine(y,4,1,0); e=yday0(yy,d.month,d.day)
    (ok if g==e else bad).append(('start',yy,g,e))
    d=datetime.date(yy,10,31)
    while d.weekday()!=6: d-=datetime.timedelta(days=1)
    g=engine(y,10,5,0); e=yday0(yy,d.month,d.day)
    (ok if g==e else bad).append(('end',yy,g,e))
print('PASS',len(ok),'FAIL',len(bad),bad[:4])
# reverse control: flip polarity
def engine_bad(y,m,nth,wday):
    tab = A if (y&3)==0 else B
    base1=tab[m]+1
    v=365*y+((y-1)>>2)+base1-0x63db
    r=v-(abs(v)//7)*(1 if v>=0 else -1)
    if r<0:r+=7
    ecx=base1+7*nth-r+wday
    if r > wday: ecx-=7
    return ecx
f=sum(1 for yy in range(1990,2031) if engine_bad(yy-1900,4,1,0)!=yday0(yy,4,1+0))
print('ctrl flip polarity mismatches(31 yrs):',f)
