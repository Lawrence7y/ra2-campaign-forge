import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def trunc7(v):
    q=abs(v)//7
    if v<0: q=-q
    return v-q*7
def engine(y,m,nth,wday):   # y=tm_year, m=tm_mon(0-based); returns 0-based yday1? -> ecx
    tab=A if (y&3)==0 else B
    base1=tab[m]+1
    v=365*y+((y-1)>>2)+base1-0x63db
    r=trunc7(v)
    ecx=base1+7*nth-r+wday
    if r<=wday: ecx-=7
    if nth==5:
        if ecx>tab[m+1]: ecx-=7
    return ecx
def yday0(y,m,d): return (datetime.date(y,m,d)-datetime.date(y,1,1)).days
ok=[];bad=[]
for yy in range(1990,2031):
    y=yy-1900
    d=datetime.date(yy,4,1)
    while d.weekday()!=6: d+=datetime.timedelta(days=1)
    g=engine(y,3,1,0); e=yday0(yy,d.month,d.day)   # 注意 m 是 0-based：April=3
    (ok if g==e else bad).append(('start',yy,g,e))
    d=datetime.date(yy,10,31)
    while d.weekday()!=6: d-=datetime.timedelta(days=1)
    g=engine(y,9,5,0); e=yday0(yy,d.month,d.day)
    (ok if g==e else bad).append(('end',yy,g,e))
print('PASS',len(ok),'/',len(ok)+len(bad),'FAIL',len(bad))
for b in bad[:8]: print(' ',b)
