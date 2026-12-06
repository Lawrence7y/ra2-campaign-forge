import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
def r_of(y,m,C):
    tab=A if (y&3)==0 else B
    base=tab[m]+1
    v=365*y+((y-1)>>2)+base-C
    return v%7
def wd0(y,m):
    d=datetime.date(y,m,1); return (d.weekday()+1)%7   # 0=Sunday
for conv in ('tm_year','full'):
    for C in (0x63db,):
        ds=set()
        for yy in range(1900,2101):
            yv = (yy-1900) if conv=='tm_year' else yy
            for m in range(1,13):
                ds.add((r_of(yv,m,C)-wd0(yy,m))%7)
        print(conv, hex(C), sorted(ds))
# solve C for tm_year convention: fix y=90,m=4 => wd0=0
def solve(yv,m,target):
    tab=A if (yv&3)==0 else B
    base=tab[m]+1
    v0=365*yv+((yv-1)>>2)+base
    return [(v0-k)%7 for k in [0]]
print('check: r for (90,4) with C=', hex(365*90+22+91-0x63db))
# find C such that r == wd0 for all
for conv in ('tm_year','full'):
    good=None
    for C in range(0x6000,0x7000):
        ok=True
        for yy in (1990,1991,1992,1993,1995,1996,2000,2001,2024,2025):
            yv=(yy-1900) if conv=='tm_year' else yy
            for m in range(1,13):
                if r_of(yv,m,C)!=wd0(yy,m): ok=False;break
            if not ok: break
        if ok: good=C;break
    print(conv,'C found', hex(good) if good else None)
