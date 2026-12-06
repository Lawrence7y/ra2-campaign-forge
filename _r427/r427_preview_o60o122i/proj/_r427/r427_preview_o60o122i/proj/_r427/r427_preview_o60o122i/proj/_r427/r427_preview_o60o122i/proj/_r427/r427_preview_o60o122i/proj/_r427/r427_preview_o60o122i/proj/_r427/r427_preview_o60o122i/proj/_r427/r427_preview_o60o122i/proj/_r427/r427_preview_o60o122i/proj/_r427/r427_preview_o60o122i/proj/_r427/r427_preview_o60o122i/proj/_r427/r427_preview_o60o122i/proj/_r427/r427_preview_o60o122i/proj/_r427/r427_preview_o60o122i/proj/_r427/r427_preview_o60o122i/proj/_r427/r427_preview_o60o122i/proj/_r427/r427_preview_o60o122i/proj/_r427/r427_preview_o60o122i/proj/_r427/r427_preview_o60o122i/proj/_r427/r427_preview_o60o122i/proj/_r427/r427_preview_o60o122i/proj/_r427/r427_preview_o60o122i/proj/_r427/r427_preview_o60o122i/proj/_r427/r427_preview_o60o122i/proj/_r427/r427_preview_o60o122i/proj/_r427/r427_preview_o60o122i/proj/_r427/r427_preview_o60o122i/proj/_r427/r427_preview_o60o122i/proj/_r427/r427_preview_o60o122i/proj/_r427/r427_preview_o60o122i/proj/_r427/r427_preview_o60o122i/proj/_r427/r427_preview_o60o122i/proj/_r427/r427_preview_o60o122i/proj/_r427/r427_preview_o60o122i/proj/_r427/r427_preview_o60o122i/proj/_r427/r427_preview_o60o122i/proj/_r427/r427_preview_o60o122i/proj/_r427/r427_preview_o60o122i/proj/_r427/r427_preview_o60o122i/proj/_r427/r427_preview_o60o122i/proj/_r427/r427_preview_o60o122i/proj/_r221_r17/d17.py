import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def engine(y,m,nth,wday):
    # y = tm_year (year-1900); returns 1-based yday per 0x7d5178 rulemode==1
    tab = A if (y&3)==0 else B
    base = tab[m]+1              # ecx = base+1
    v = 365*y + ((y-1)>>2) + base - 0x63db
    # cdq/idiv 7 (signed)
    q = abs(v)//7
    if v<0: q=-q
    r = v-q*7
    ecx = base
    if r > wday: ecx = ecx + (7*nth - r + wday) - 7
    else:        ecx = ecx + (7*nth - r + wday)
    if nth==5:
        nxt = (A if (y&3)==0 else B)[m+1]
        if ecx > nxt: ecx -= 7
    return ecx
def yday1(y,m,d): return (datetime.date(y,m,d)-datetime.date(y,1,1)).days+1
ok=[];bad=[]
for yy in range(1990,2007):
    y=yy-1900
    d=datetime.date(yy,4,1)
    while d.weekday()!=6: d+=datetime.timedelta(days=1)
    got=engine(y,4,1,0); exp=yday1(yy,d.month,d.day)
    (ok if got==exp else bad).append(('start',yy,got,exp))
    d=datetime.date(yy,10,31)
    while d.weekday()!=6: d-=datetime.timedelta(days=1)
    got=engine(y,10,5,0); exp=yday1(yy,d.month,d.day)
    (ok if got==exp else bad).append(('end',yy,got,exp))
print('PASS',len(ok),'FAIL',len(bad)); print(bad[:6])
# reverse control: swap wday arg
bad2=0
for yy in range(1990,2007):
    y=yy-1900
    if engine(y,4,1,1)!=engine(y,4,1,0): bad2+=1
print('reverse ctrl (wday=1 differs):',bad2)
# reverse ctrl: rulemode==0 form
def rm0(y,m,day):
    return (A if (y&3)==0 else B)[m]+day
print('rm0 check y=2000 m=1 d=1 ->', rm0(100,1,1), 'yday1=1')
print('rm0 check y=2000 m=12 d=31 ->', rm0(100,12,31), 'yday1=366')
