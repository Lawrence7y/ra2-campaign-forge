import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]   # 0x87d57c, used when (year&3)==0
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333] # 0x87d5b0, else
def calc(which,rulemode,year,month,nth,wday,day,h,mi,s,ms):
    if rulemode==1:
        tab = A if (year & 3)==0 else B
        base = tab[month]
        edx_div = 7
        v = 365*year + ((year-1)>>2) + base + 1 - 0x63db
        # idiv 7
        q = int(v/7); r = v - q*7
        if v < 0 and r>0: q-=1; r=v-q*7
        ecx = base+1
        if r > wday:
            ecx = ecx + (7*nth - r + wday) - 7
        else:
            ecx = ecx + (7*nth - r + wday)
        if nth==5:
            esi = (A if (year&3)==0 else B)[month+1]
            if ecx > esi: ecx -= 7
    else:
        ecx = (A if (year&3)==0 else B)[month] + day
    tot = ((h*60+mi)*60+s)*1000
    return ecx, tot
def yday0(y,m,d): return (datetime.date(y,m,d)-datetime.date(y,1,1)).days
ok=0; bad=[]
for y in range(1990,2007):
    # first Sunday of April
    d=datetime.date(y,4,1)
    while d.weekday()!=6: d+=datetime.timedelta(days=1)
    ecx,tot=calc(1,1,y,4,1,0,0,2,0,0,0)
    good = (ecx==yday0(y,d.month,d.day)); ok+=good
    if not good: bad.append((y,'start',ecx,yday0(y,d.month,d.day)))
    # last Sunday of October
    d=datetime.date(y,10,31)
    while d.weekday()!=6: d-=datetime.timedelta(days=1)
    ecx2,_=calc(0,1,y,10,5,0,0,2,0,0,0)
    good2=(ecx2==yday0(y,d.month,d.day)); ok+=good2
    if not good2: bad.append((y,'end',ecx2,yday0(y,d.month,d.day)))
print('matches',ok,'of',2*(2007-1990))
print('mismatches',bad[:20])
