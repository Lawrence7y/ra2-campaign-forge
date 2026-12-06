# R279 main-session: independent verification of the slot-54 sharing claim + slot map of three vtables
import n_util as U
TEXT_LO, TEXT_HI = 0x401000, 0x401000+0x3df38d
RD_LO, RD_HI = U.SECS[1][1], U.SECS[1][1]+U.SECS[1][4]
res=[]
def chk(name, cond, detail=""):
    res.append((name,cond,detail)); print(("PASS " if cond else "FAIL ")+name+(" | "+detail if detail else ""))
def table_len(vt):
    n=0
    while True:
        v=U.u32(vt+4*n)
        if v is None or not (TEXT_LO<=v<TEXT_HI): break
        n+=1
    return n
TP={0x7e1964:("MouseClass",0x7fab38),0x7edfb4:("TabClass",0x805ea0),0x7f1094:("ScrollClass",0x809060)}
print("== A. three tables: COL identity, length, slot 54 ==")
for vt,(nm,col_exp) in TP.items():
    col=U.u32(vt-4); L=table_len(vt)
    td=U.u32(col+0xc); nmm=U.rd(td+8,80).split(b'\0')[0].decode()
    chd=U.u32(col+0x10); nb=U.u32(chd+8)
    s54=U.u32(vt+54*4); s0=U.u32(vt)
    print(f" {nm}: vt={vt:#x} col={col:#x}(exp {col_exp:#x}) tdname={nmm} numBase={nb} len={L} slot0={s0:#x} slot54={s54:#x} slot55={U.u32(vt+55*4):#x} slot53={U.u32(vt+53*4):#x}")
    chk(f"{nm} COL matches", col==col_exp, f"{col:#x}")
    chk(f"{nm} slot54==0x6d04f0", s54==0x6d04f0, f"{s54:#x}")
    chk(f"{nm} slot0==0x4f4240", s0==0x4f4240, f"{s0:#x}")
    chk(f"{nm} len>54", L>54, f"len={L}")
# negative control: ShapeButton table length and slot54
L=table_len(0x7e8088); print(f" ShapeButtonClass 0x7e8088 len={L} slot54={U.u32(0x7e8088+54*4)}")
chk("ShapeButton len<=54", L<=54, f"len={L}")
print("\n== B. slot 54 uniqueness across all .rdata vtables (how many tables hold 0x6d04f0 at slot 54) ==")
cnt=0; other=[]
va=RD_LO
while va+4<=RD_HI:
    if U.u32(va)==0x6d04f0:
        cnt+=1
        # find enclosing base by walking back
        b=va
        while True:
            p=U.u32(b-4)
            if p is None or not (TEXT_LO<=p<TEXT_HI): break
            b-=4
        other.append((va,b,(va-b)//4))
    va+=4
print(" dword sites of 0x6d04f0:", [(hex(a),hex(b),s) for a,b,s in other])
chk("exactly 3 sites", cnt==3, f"cnt={cnt}")
chk("all at zero-based slot 54", all(s==54 for _,_,s in other), str([s for _,_,s in other]))
print("\n== C. 0x6d04f0 func body delimitation: ret-4 count ==")
ins=U.txt(0x6d04f0,0x190)
rets=[(a,b,m,o) for a,b,m,o in ins if m in ('ret','retf')]
print(" ret sites:", [(hex(a),b,m,o) for a,b,m,o in rets])
chk("4 ret sites", len(rets)==4, str(len(rets)))
chk("all ret 4", all(r[3].strip()=='4' for r in rets), str([r[3] for r in rets]))
chk("ret addrs", [r[0] for r in rets]==[0x6d053a,0x6d05c0,0x6d064a,0x6d0679], str([hex(r[0]) for r in rets]))
print(f" instrs in 0x6d04f0..0x6d0679 = {len(ins)}  bytes={0x6d067c-0x6d04f0}")
print("\n== D. 20 gadget tables: +0x5c slot all == 0x4e1a00 ==")
GT=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,0x7e81a4,0x7e92bc,
    0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
vals=[U.u32(vt+0x5c) for vt in GT]
print(" +0x5c values:", [hex(v) for v in vals])
chk("20/20 == 0x4e1a00", all(v==0x4e1a00 for v in vals), f"distinct={len(set(vals))}")
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c,_ in res if c), sum(1 for _,c,_ in res if not c)))
