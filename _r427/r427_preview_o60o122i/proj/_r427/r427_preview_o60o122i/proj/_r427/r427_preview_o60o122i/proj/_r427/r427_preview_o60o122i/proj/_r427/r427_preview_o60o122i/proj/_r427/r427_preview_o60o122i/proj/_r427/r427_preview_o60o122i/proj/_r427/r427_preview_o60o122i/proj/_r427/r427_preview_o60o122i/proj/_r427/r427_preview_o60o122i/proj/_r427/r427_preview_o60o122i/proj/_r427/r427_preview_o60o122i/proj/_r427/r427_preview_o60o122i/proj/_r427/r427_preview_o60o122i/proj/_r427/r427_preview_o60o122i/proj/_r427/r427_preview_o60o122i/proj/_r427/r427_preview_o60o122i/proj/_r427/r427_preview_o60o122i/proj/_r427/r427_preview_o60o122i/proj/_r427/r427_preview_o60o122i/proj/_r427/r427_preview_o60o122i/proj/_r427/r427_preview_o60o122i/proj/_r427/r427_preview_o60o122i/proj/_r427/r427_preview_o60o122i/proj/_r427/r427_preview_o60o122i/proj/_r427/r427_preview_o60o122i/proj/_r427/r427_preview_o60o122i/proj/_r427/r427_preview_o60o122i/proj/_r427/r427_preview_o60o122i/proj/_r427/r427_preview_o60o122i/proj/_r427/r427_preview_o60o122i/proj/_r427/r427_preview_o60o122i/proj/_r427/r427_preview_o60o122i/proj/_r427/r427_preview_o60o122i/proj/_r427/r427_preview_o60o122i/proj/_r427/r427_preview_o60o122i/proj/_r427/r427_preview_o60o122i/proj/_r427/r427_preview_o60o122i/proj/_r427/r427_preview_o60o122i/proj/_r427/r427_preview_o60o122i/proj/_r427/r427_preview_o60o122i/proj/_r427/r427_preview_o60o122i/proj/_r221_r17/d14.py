import datetime
A=[0,-1,30,59,90,120,151,181,212,243,273,304,334]
B=[365,-1,30,58,89,119,150,180,211,242,272,303,333]
C=0x63db
deltas=set()
bad=[]
for y in range(1900,2101):
    tab = A if (y%4==0) else B
    for m in range(1,13):
        base=tab[m]+1
        r=(365*y + ((y-1)>>2) + base - C) % 7
        d=datetime.date(y,m,1)
        wd=(d.weekday()+1)%7   # 0=Sunday
        deltas.add((r-wd)%7)
print('distinct deltas (r - realWd) mod 7:', deltas)
# base correctness vs yday0
badbase=[(y,m,B[m]+1) for y in (1990,1991) for m in range(1,13) if (B[m]+1)!=(datetime.date(y,m,1)-datetime.date(y,1,1)).days and y%4]
print('base mismatches non-leap:', badbase[:5])
badA=[(y,m,A[m]+1) for y in (1992,1996) for m in range(1,13) if (A[m]+1)!=(datetime.date(y,m,1)-datetime.date(y,1,1)).days]
print('base mismatches leap:', badA[:5])
