# R279 main-session verification: slot-54 override chain + ret-form correction + 20-table slot identity
import n_util as U
TEXT_LO, TEXT_HI = 0x401000, 0x401000+0x3df38d
RD_LO, RD_HI = U.SECS[1][1], U.SECS[1][1]+U.SECS[1][4]
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
def body(f, maxlen=0x400):
    out=[]
    for a,b,m,o in U.txt(f,maxlen):
        out.append((a,b,m,o))
        if m.startswith('ret'): break
    return out
print("=== 1. ret form of the three shared gadget slots (R278 claimed all ret 4) ===")
for f,slot in ((0x4e1570,0x2c),(0x4e1920,0x34),(0x4e1a00,0x5c)):
    bd=body(f)
    last=bd[-1]
    print(f"  {f:#x} (+{slot:#x} slot): {len(bd)} instrs, last={last[0]:#x} {last[1]} {last[2]} {last[3]}")
    chk(f"{f:#x} terminates with ret", last[2].startswith('ret'), f"{last[1]} {last[2]} {last[3]}")
print("\n  R278 claim was: 0x4e1570 / 0x4e1920 / 0x4e1a00 all ret 4")
r1570=body(0x4e1570)[-1]; r1920=body(0x4e1920)[-1]; r1a00=body(0x4e1a00)[-1]
chk("0x4e1a00 is plain ret (c3), NOT ret 4 -> refutes R278 wording", r1a00[1]=='c3', f"bytes={r1a00[1]}")

print("\n=== 2. slot 54 along the RTTI chain: which class introduces it, and override relation ===")
CHAIN=["GScreenClass","MapClass","DisplayClass","RadarClass","PowerClass","SidebarClass","TabClass","ScrollClass","MouseClass"]
VTS=[]; va=RD_LO+4
while va+4<=RD_HI:
    col=U.u32(va-4)
    if col:
        td=U.u32(col+0xc); chd=U.u32(col+0x10)
        if td and chd:
            nm=U.rd(td+8,80); nb=U.u32(chd+8)
            if nm and nb is not None and nb<=40 and nm.startswith(b".?A") and U.in_text(U.u32(va) or 0):
                n=0
                while True:
                    v=U.u32(va+4*n)
                    if v is None or not(TEXT_LO<=v<TEXT_HI): break
                    n+=1
                VTS.append((va,col,nm.split(b'\0')[0].decode('latin1'),U.u32(col+4)))
                va+=4*max(n,1); continue
    va+=4
print("  vtables enumerated:", len(VTS))
found={}
for vt,col,nm,md in VTS:
    short=nm[4:].replace("@@","")
    if short in CHAIN and md==0 and short not in found: found[short]=vt
print("  chain main-view vtables found:", {k:hex(v) for k,v in found.items()})
def tlen(vt):
    L=0
    while True:
        v=U.u32(vt+4*L)
        if v is None or not(TEXT_LO<=v<TEXT_HI): break
        L+=1
    return L
rows=[]
for c in CHAIN:
    if c not in found: continue
    vt=found[c]; L=tlen(vt)
    rows.append((CHAIN.index(c),c,vt,L,U.u32(vt+54*4) if L>54 else None))
rows.sort()
for _,c,vt,L,s54 in rows:
    print(f"   {c:14s} vt={vt:#010x} len={L:3d} slot54={'absent' if s54 is None else hex(s54)}")
chk("9 chain main views measured", len(rows)==9, str(len(rows)))
chk("SidebarClass is first chain class reaching slot 54, value 0x6a7d70",
    [r[4] for r in rows if r[4]==0x6a7d70]==[0x6a7d70] and [r[1] for r in rows if r[4]==0x6a7d70]==["SidebarClass"],
    str([(r[1],hex(r[4]) if r[4] else None) for r in rows if r[4] is not None]))
chk("Tab/Scroll/Mouse slot54 == 0x6d04f0 (override of Sidebar impl)",
    [r[1] for r in rows if r[4]==0x6d04f0]==["TabClass","ScrollClass","MouseClass"], str([r[1] for r in rows if r[4]==0x6d04f0]))
chk("all chain classes below SidebarClass have len <= 54",
    all(r[3]<=54 for r in rows if r[3]!=55), str([(r[1],r[3]) for r in rows if r[3]<=54]))

print("\n=== 3. 0x6d04f0 calls 0x6a7d70 directly (E8) at 0x6d04fc -> base impl wrapped ===")
t=U.rd(0x401000,0x3df38d)
calls=[]
for i in range(len(t)-5):
    if t[i]==0xE8:
        rel=int.from_bytes(t[i+1:i+5],'little',signed=True)
        if 0x401000+i+5+rel==0x6a7d70: calls.append(0x401000+i)
print("  E8 callers of 0x6a7d70:", [hex(x) for x in calls])
chk("0x6d04fc is the only E8 caller of 0x6a7d70", calls==[0x6d04fc], str([hex(x) for x in calls]))

print("\n=== 4. 20 gadget tables: +0x2c/+0x34/+0x5c triple identity ===")
GT=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,0x7e81a4,0x7e92bc,
    0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
tri=[(U.u32(v+0x2c),U.u32(v+0x34),U.u32(v+0x5c)) for v in GT]
chk("20/20 triple == (0x4e1570,0x4e1920,0x4e1a00)",
    all(x==(0x4e1570,0x4e1920,0x4e1a00) for x in tri), f"distinct={len(set(tri))}")
print("\n=== 5. does any of the 20 tables reach slot 54 with 0x6d04f0 (negative control) ===")
hits=[v for v in GT if U.u32(v+54*4)==0x6d04f0]
lens=[]
for v in GT:
    L=0
    while True:
        x=U.u32(v+4*L)
        if x is None or not(TEXT_LO<=x<TEXT_HI): break
        L+=1
    lens.append(L)
print("  gadget table lengths:", lens)
chk("no gadget table reaches slot 54 with 0x6d04f0", hits==[], str([hex(h) for h in hits]))
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c in res if c), sum(1 for _,c in res if not c)))
