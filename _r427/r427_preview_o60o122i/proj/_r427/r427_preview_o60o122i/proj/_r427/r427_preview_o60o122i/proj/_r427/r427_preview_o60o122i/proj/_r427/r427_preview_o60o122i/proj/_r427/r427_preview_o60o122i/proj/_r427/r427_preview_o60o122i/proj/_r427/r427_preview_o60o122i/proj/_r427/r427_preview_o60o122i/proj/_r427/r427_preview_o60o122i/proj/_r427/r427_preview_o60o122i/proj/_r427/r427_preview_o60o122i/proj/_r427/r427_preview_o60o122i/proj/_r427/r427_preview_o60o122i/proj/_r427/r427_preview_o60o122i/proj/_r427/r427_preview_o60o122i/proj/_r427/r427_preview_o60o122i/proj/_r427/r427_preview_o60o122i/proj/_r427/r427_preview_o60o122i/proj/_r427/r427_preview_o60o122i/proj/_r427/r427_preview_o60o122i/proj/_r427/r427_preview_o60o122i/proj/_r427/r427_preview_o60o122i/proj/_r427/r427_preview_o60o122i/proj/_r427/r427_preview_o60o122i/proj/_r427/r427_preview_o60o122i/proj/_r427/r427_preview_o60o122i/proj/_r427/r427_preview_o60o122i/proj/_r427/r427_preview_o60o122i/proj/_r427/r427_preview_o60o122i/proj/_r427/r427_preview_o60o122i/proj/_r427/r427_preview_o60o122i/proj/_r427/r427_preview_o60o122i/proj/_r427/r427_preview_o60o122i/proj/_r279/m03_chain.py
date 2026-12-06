# R279 main: correct vtable enumeration. A vtable VT has dword[VT-4] == COL VA; COL = {sig, mdisp, pTD, pCHD, ...}
import n_util as U
TEXT_LO, TEXT_HI = 0x401000, 0x401000+0x3df38d
RD_LO, RD_HI = U.SECS[1][1], U.SECS[1][1]+U.SECS[1][4]
def nm_td(td):
    b=U.rd(td+8,200) if td else None
    return b.split(b'\0')[0].decode('latin1') if b else ""
def col_ok(col):
    td=U.u32(col+0xc); chd=U.u32(col+0x10)
    if not td or not chd: return None
    n=nm_td(td)
    if not n.startswith(".?A"): return None
    nb=U.u32(chd+8)
    if nb is None or nb>40: return None
    return (n, U.u32(col+4), nb)
VTS=[]
va=RD_LO+4
while va+4<=RD_HI:
    col=U.u32(va-4)
    c=col_ok(col) if col else None
    s0=U.u32(va)
    if c and s0 is not None and TEXT_LO<=s0<TEXT_HI:
        n=0
        while True:
            v=U.u32(va+4*n)
            if v is None or not(TEXT_LO<=v<TEXT_HI): break
            n+=1
        VTS.append((va, col, c[0], c[1], c[2], n))
        va+=4*n
    else: va+=4
print("real vtables found:", len(VTS))
print("distinct COLs:", len(set(v[1] for v in VTS)))
def s(l): return l[4:].replace("@@","")
CHAIN=["UIUnknown","UIGameMap","GScreenClass","MapClass","DisplayClass","RadarClass","PowerClass","SidebarClass","TabClass","ScrollClass","MouseClass","INoticeSink","GadgetClass","ControlClass","ToggleClass","ShapeButtonClass","LinkClass"]
print("\n%-18s %-11s %-11s %-7s %-4s %-11s %-11s %-11s" % ("class","vt","COL","mdisp","len","slot52","slot53","slot54"))
rows=[]
for vt,col,n,mdisp,nb,L in VTS:
    short=s(n)
    if short in CHAIN:
        rows.append((CHAIN.index(short),short,vt,col,mdisp,L,U.u32(vt+52*4),U.u32(vt+53*4),U.u32(vt+54*4)))
rows.sort()
for _,short,vt,col,mdisp,L,a,b,c in rows:
    print("%-18s %#010x %#010x %-7d %-4d %#010x %#010x %#010x"%(short,vt,col,mdisp,L,a,b,c))
print("\n== summary ==")
print(" chain tables:", len(rows))
print(" slot54==0x6d04f0:", [(r[1],hex(r[2]),r[4]) for r in rows if r[8]==0x6d04f0])
print(" len>=55:", [(r[1],hex(r[2]),r[4],r[5]) for r in rows if r[5]>=55])
print(" len<55 :", [(r[1],hex(r[2]),r[4],r[5]) for r in rows if r[5]<55])
from collections import Counter
print(" slot53 counts:", [(hex(k),v) for k,v in Counter(r[7] for r in rows).items()])
print(" slot52 counts:", [(hex(k),v) for k,v in Counter(r[6] for r in rows).items()])
print("\n tables holding 0x6d02b0 at slot53:", [(r[1],hex(r[2]),r[4]) for r in rows if r[7]==0x6d02b0])
print(" tables holding 0x4f4240 at slot0 :", [(r[1],hex(r[2]),r[4]) for r in rows if U.u32(r[2])==0x4f4240])
