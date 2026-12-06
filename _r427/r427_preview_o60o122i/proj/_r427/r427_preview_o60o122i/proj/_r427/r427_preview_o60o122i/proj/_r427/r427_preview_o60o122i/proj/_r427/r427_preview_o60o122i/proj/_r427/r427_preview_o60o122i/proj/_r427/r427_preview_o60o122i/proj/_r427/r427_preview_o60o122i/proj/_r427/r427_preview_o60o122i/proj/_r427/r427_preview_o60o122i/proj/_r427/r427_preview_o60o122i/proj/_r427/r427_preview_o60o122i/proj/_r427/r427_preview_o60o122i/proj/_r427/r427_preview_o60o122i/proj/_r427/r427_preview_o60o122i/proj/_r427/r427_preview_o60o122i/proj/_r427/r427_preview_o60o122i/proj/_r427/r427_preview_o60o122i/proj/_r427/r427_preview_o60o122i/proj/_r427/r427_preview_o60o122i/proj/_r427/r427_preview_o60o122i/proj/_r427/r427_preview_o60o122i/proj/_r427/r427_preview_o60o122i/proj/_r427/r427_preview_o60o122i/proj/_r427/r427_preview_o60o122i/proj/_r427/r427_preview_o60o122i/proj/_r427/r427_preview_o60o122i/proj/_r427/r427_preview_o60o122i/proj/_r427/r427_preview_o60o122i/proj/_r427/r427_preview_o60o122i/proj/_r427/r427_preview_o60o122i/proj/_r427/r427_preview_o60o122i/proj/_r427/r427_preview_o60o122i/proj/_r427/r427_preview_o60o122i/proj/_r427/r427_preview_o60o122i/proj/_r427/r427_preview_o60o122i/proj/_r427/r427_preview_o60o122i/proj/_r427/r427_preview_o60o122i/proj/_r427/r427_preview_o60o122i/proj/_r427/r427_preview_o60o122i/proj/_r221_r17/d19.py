import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def trunc7(v):
    q = abs(v)//7
    if v<0: q=-q
    return q, v-q*7          # x86 idiv: remainder has dividend's sign
def engine(y,m,nth,wday):
    tab = A if (y&3)==0 else B
    base1 = tab[m]+1
    v = 365*y + ((y-1)>>2) + base1 - 0x63db
    q,r = trunc7(v)
    ecx = base1 + 7*nth - r + wday
    if r > wday: ecx -= 7
    if nth==5:
        nxt = tab[m+1]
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
print('PASS',len(ok),'/',len(ok)+len(bad),'FAIL',len(bad),bad[:4])
def engine_bad(y,m,nth,wday):
    tab=A if (y&3)==0 else B; base1=tab[m]+1
    v=365*y+((y-1)>>2)+base1-0x63db; q,r=trunc7(v)
    ecx=base1+7*nth-r+wday
    if r <= wday: ecx-=7
    return ecx
f=0
for yy in range(1990,2031):
    y=yy-1900
    d=datetime.date(yy,4,1)
    while d.weekday()!=6: d+=datetime.timedelta(days=1)
    if engine_bad(y,4,1,0)!=yday0(yy,d.month,d.day): f+=1
print('ctrl: flipped polarity start mismatches/41 =',f)
# nth=5 clamp control
c0=sum(1 for yy in range(1990,2031) if engine(yy-1900,10,5,0)!=engine(yy-1900,10,5,0))
print('sanity',c0)
def engine_noclamp(y,m,nth,wday):
    tab=A if (y&3)==0 else B; base1=tab[m]+1
    v=365*y+((y-1)>>2)+base1-0x63db; q,r=trunc7(v)
    ecx=base1+7*nth-r+wday
    if r>wday: ecx-=7
    return ecx
diff=[yy for yy in range(1990,2031) if engine_noclamp(yy-1900,10,5,0)!=engine(yy-1900,10,5,0)]
print('ctrl: nth=5 clamp matters for years', diff)
