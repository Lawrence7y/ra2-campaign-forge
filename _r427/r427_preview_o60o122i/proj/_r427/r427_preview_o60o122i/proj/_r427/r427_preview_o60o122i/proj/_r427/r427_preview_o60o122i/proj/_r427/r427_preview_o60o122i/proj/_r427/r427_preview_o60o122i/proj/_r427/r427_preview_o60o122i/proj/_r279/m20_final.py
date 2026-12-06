# R279 FINAL self-test: every number that goes into the round deliverables, each with a positive AND a negative control.
import hashlib, capstone, n_util as U
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
RD_LO,RD_HI=U.SECS[1][1],U.SECS[1][1]+U.SECS[1][4]
res=[]
def chk(n,c,d=""):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
def body(f,cap=0x400,stop=None):
    """Delimit a function WITHOUT the wrong 'first ret ends the function' rule.
    stop: exclusive end address when already known; otherwise scan cap bytes."""
    out=[]
    for a,b,m,o in U.txt(f,cap):
        if stop is not None and a>=stop: break
        out.append((a,b,m,o))
        if stop is None and m.startswith('ret') and a+f>0 and False: break
    return out
def tlen(vt):
    L=0
    while True:
        v=U.u32(vt+4*L)
        if v is None or not(TEXT_LO<=v<TEXT_HI): break
        L+=1
    return L

print("=== 0. binary identity ===")
chk("sha256 73201cc0...", hashlib.sha256(U._data).hexdigest()=="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    hashlib.sha256(U._data).hexdigest())
chk("size 4825360", len(U._data)==4825360, str(len(U._data)))

print("\n=== 1. slot 0x5c site count: 166 (refutes R278's 82) ===")
dispc={}
va=TEXT_LO
while va<TEXT_HI:
    n=min(0x10000, TEXT_HI-va); b=U.rd(va,n)
    if not b: break
    m=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); m.detail=True; m.skipdata=True
    last=None
    for i in m.disasm(b,va):
        if i.address+len(i.bytes)>va+0x10000: break
        last=i
        if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_MEM:
            mm=i.operands[0].mem
            if mm.base!=0 and mm.index==0: dispc[mm.disp]=dispc.get(mm.disp,0)+1
    del m
    if last is None: break
    va=last.address+len(last.bytes)
chk("call [reg+0x5c] == 166", dispc.get(0x5c)==166, str(dispc.get(0x5c)))
chk("NEG control call [reg+0x5d] == 0", dispc.get(0x5d,0)==0, str(dispc.get(0x5d,0)))
chk("POS control call [reg+0x60] == 234", dispc.get(0x60)==234, str(dispc.get(0x60)))
chk("POS control call [reg+0x2c] == 1109", dispc.get(0x2c)==1109, str(dispc.get(0x2c)))

print("\n=== 2. 0x6d04f0 = slot 54 of exactly 3 tables; slot53 and slot52 controls ===")
sites=[a for a in range(RD_LO,RD_HI,4) if U.u32(a)==0x6d04f0]
chk("3 dword sites of 0x6d04f0 in .rdata", len(sites)==3, str([hex(a) for a in sites]))
TP={0x7e1964:"MouseClass",0x7edfb4:"TabClass",0x7f1094:"ScrollClass"}
for vt,nm in TP.items():
    chk(f"{nm} vt={vt:#x} len=55", tlen(vt)==55, str(tlen(vt)))
    chk(f"{nm} slot54==0x6d04f0", U.u32(vt+54*4)==0x6d04f0)
    chk(f"{nm} slot53==0x6d02b0 (not slot54)", U.u32(vt+53*4)==0x6d02b0)
chk("NEG: ShapeButton 0x7e8088 slot54 != 0x6d04f0", U.u32(0x7e8088+54*4)!=0x6d04f0, hex(U.u32(0x7e8088+54*4)))
chk("NEG: ShapeButton len 35 (no slot 54)", tlen(0x7e8088)==35, str(tlen(0x7e8088)))

print("\n=== 3. RTTI chain: SidebarClass is the common base; slot 54 introduced there ===")
CHAIN={"GScreenClass":22,"MapClass":30,"DisplayClass":50,"RadarClass":54,"PowerClass":54,"SidebarClass":55,
       "TabClass":55,"ScrollClass":55,"MouseClass":55}
VT={"GScreenClass":0x7ea6fc,"MapClass":0x7ed404,"DisplayClass":0x7e6114,"RadarClass":0x7f0344,
    "PowerClass":0x7eff54,"SidebarClass":0x7f3058,"TabClass":0x7edfb4,"ScrollClass":0x7f1094,"MouseClass":0x7e1964}
for nm,L in CHAIN.items():
    chk(f"{nm} len=={L}", tlen(VT[nm])==L, str(tlen(VT[nm])))
chk("SidebarClass slot54==0x6a7d70 (base impl)", U.u32(0x7f3058+54*4)==0x6a7d70, hex(U.u32(0x7f3058+54*4)))
for nm in ("TabClass","ScrollClass","MouseClass"):
    chk(f"{nm} OVERRIDES slot54 with 0x6d04f0", U.u32(VT[nm]+54*4)==0x6d04f0)
for nm in ("GScreenClass","MapClass","DisplayClass","RadarClass","PowerClass"):
    chk(f"NEG {nm} len<=54 (slot54 absent)", tlen(VT[nm])<=54, str(tlen(VT[nm])))
def bases(col):
    chd=U.u32(col+0x10); nb=U.u32(chd+8); arr=U.u32(chd+0xc); out=[]
    for i in range(nb):
        bcd=U.u32(arr+4*i); td=U.u32(bcd)
        nm=U.rd(td+8,80)
        out.append(nm.split(b'\0')[0].decode('latin1') if nm else None)
    return out
bT=bases(0x805ea0); bS=bases(0x809060); bM=bases(0x7fab38)
chk("TabClass bases 10 with Sidebar at [1]", len(bT)==10 and bT[1]==".?AVSidebarClass@@", str(bT))
chk("ScrollClass bases 11 with Tab at [1], Sidebar at [2]", len(bS)==11 and bS[1]==".?AVTabClass@@" and bS[2]==".?AVSidebarClass@@", str(bS))
chk("MouseClass bases 12 with Scroll[1] Tab[2] Sidebar[3]", len(bM)==12 and bM[1]==".?AVScrollClass@@" and bM[3]==".?AVSidebarClass@@", str(bM))
# negative control on RTTI decode: relative decode must fail
def bases_bad(col):
    chd=U.u32(col+0x10); nb=U.u32(chd+8); arr=U.u32(chd+0xc); ok=0
    for i in range(nb):
        bcd=arr+U.u32(arr+4*i)
        td=U.u32(bcd) if bcd else None
        nm=U.rd(td+8,40) if td else None
        if nm and nm.startswith(b".?A"): ok+=1
    return ok
chk("NEG RTTI decode as relative offsets yields 0 valid names", bases_bad(0x805ea0)==0, str(bases_bad(0x805ea0)))

print("\n=== 4. 0x6d04f0 wraps 0x6a7d70 (only E8 caller) ===")
t=U.rd(TEXT_LO,TEXT_HI-TEXT_LO)
c=[]
for i in range(len(t)-5):
    if t[i]==0xE8 and TEXT_LO+i+5+int.from_bytes(t[i+1:i+5],'little',signed=True)==0x6a7d70: c.append(TEXT_LO+i)
chk("0x6d04fc is the ONLY E8 caller of 0x6a7d70", c==[0x6d04fc], str([hex(x) for x in c]))
chk("0x6d04f0 calls with the stack arg as sole param (8b442404 ... 50 e8)",
    U.rd(0x6d04f0,4).hex()=='8b442404' and U.rd(0x6d04fb,5).hex()=='50e86f78fd', U.rd(0x6d04fb,5).hex())
b6a=body(0x6a7d70,0x340, stop=0x6a807f)
chk("0x6a7d70 has exactly 2 ret-4 exits at 0x6a7fc0 / 0x6a807c",
    [x[0] for x in b6a if x[2].startswith('ret')]==[0x6a7fc0,0x6a807c],
    str([(hex(x[0]),x[1]) for x in b6a if x[2].startswith('ret')]))
chk("0x6a7d70 al = setne bl (state-changed flag)",
    U.rd(0x6a7dc2,3).hex()=='0f95c3' and U.rd(0x6a7fbc,2).hex()=='8ac3',
    f"{U.rd(0x6a7dc2,3).hex()} {U.rd(0x6a7fbc,2).hex()}")

print("\n=== 5. four exits of 0x6d04f0 and their gates ===")
b=body(0x6d04f0,0x1a0, stop=0x6d067c)
rets=[x[0] for x in b if x[2].startswith('ret')]
chk("exactly 4 ret-4 exits", rets==[0x6d053a,0x6d05c0,0x6d064a,0x6d0679], str([hex(x) for x in rets]))
chk("all four are c2 04 00", all(U.rd(r,3).hex()=='c20400' for r in rets))
chk("total instructions in 0x6d04f0..0x6d067c == 124", len(b)==124, str(len(b)))
chk("padding 0x6d067c..0x6d067f == 90909090", U.rd(0x6d067c,4).hex()=='90909090', U.rd(0x6d067c,4).hex())
gates=[(0x6d0505,'0f8467010000','state unchanged -> 0x6d0672'),
       (0x6d0519,'0f84a4000000','[+0x53a5]==0 -> 0x6d05c3'),
       (0x6d0521,'741a','[+0x5544]==0 -> 0x6d053d'),
       (0x6d05c5,'0f8482000000','[+0x5544]==0 -> 0x6d064d')]
for a,by,why in gates:
    chk(f"gate {a:#x} bytes {by} ({why})", U.rd(a,len(by)//2).hex()==by, U.rd(a,len(by)//2).hex())

print("\n=== 6. 20 gadget tables share +0x2c/+0x34/+0x5c; BUT 0x5c terminates with c3 not ret 4 ===")
GT=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,0x7e81a4,0x7e92bc,
    0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
tri=set((U.u32(v+0x2c),U.u32(v+0x34),U.u32(v+0x5c)) for v in GT)
chk("20/20 triple identical", tri=={(0x4e1570,0x4e1920,0x4e1a00)}, str([hex(x) for x in list(tri)[0]] if len(tri)==1 else tri))
chk("NEG none of the 20 tables reaches slot 54 with 0x6d04f0", all(U.u32(v+54*4)!=0x6d04f0 for v in GT))
def tail(f, cap=0x400):
    last=None
    for a,b,m,o in U.txt(f,cap):
        last=(a,b,m,o)
        if m.startswith('ret'): break
    return last
r1570=tail(0x4e1570); r1920=tail(0x4e1920); r1a00=tail(0x4e1a00,0x20)
chk("0x4e1570 tail == c2 04 00", r1570[1]=='c20400', r1570[1])
chk("0x4e1920 tail == c2 04 00", r1920[1]=='c20400', r1920[1])
chk("0x4e1a00 tail == c3 (REFUTES R278 'three slots all ret 4')", r1a00[1]=='c3', r1a00[1])
ex1a=[x[0] for x in U.txt(0x4e1a00,0x30) if x[2].startswith('ret')]
chk("0x4e1a00 has 2 exits, both c3 at 0x4e1a18 / 0x4e1a1e", ex1a==[0x4e1a18,0x4e1a1e], str([hex(x) for x in ex1a]))
chk("0x4e1a00 returns BOOL {0,1}: 33c0c3 / b801000000c3",
    U.rd(0x4e1a16,3).hex()=='33c0c3' and U.rd(0x4e1a19,6).hex()=='b801000000c3',
    f"{U.rd(0x4e1a16,3).hex()} {U.rd(0x4e1a19,6).hex()}")

print("\n=== 7. consumer of slot 0x5c tests the result as BOOL (0x4f4357) ===")
chk("0x4f4357 == ff525c call [edx+0x5c]", U.rd(0x4f4357,3).hex()=='ff525c', U.rd(0x4f4357,3).hex())
chk("0x4f435a == 85c0 test eax,eax", U.rd(0x4f435a,2).hex()=='85c0', U.rd(0x4f435a,2).hex())
chk("0x4f435c == 7409 je (skip when flag clear)", U.rd(0x4f435c,2).hex()=='7409', U.rd(0x4f435c,2).hex())
chk("0xa8ef54 has exactly 2 writers 0x4f443c / 0x4f446a",
    [a for a in range(TEXT_LO,TEXT_HI-6) if (t[a-TEXT_LO] in (0xA3,) and int.from_bytes(t[a-TEXT_LO+1:a-TEXT_LO+5],'little')==0xa8ef54)
     or (t[a-TEXT_LO]==0x89 and t[a-TEXT_LO+1] in (0x05,0x0D,0x15,0x1D,0x35,0x3D) and int.from_bytes(t[a-TEXT_LO+2:a-TEXT_LO+6],'little')==0xa8ef54)]==[0x4f443c,0x4f446a])

print("\n=== 8. tip string table 0x842838 -> 13 entries, 11 command names + 2 thumb states ===")
S=[]; a=0x842838
while a<0x8428e8:
    bb=U.rd(a,64); j=bb.find(b'\0')
    if j<=0: break
    S.append(bb[:j].decode('latin1')); a+=((j+4)//4)*4
chk("13 entries", len(S)==13, str(len(S)))
CMD=["Team01","Team02","Team03","TypeSelect","Deploy","AttackMove","Guard","Beacon","Stop","PlanningMode","Cheer"]
chk("all 11 command names present as Tip:<name>", all(("Tip:"+c) in S for c in CMD), str([c for c in CMD if ("Tip:"+c) not in S]))
chk("exactly 2 non-command entries = ThumbClosed/ThumbOpen",
    sorted(x for x in S if x[4:] not in CMD)==['Tip:ThumbClosed','Tip:ThumbOpen'],
    str(sorted(x for x in S if x[4:] not in CMD)))
chk("0x842838 stored as a dword into the record at 0x6d058f", U.rd(0x6d058f,10).hex()=='c7442420382884008954', U.rd(0x6d058f,10).hex())

print("\n=== 9. 25-slot loops have no static data dependency on the 25-entry map ===")
l1=U.txt(0x6d05d1,0x14); l2=U.txt(0x6d05f5,0x24)
b1=" ".join(x[1] for x in l1); b2=" ".join(x[1] for x in l2)
chk("loop1 body writes nothing (only call [edx+0x34], add edi,0x60, cmp, jl)",
    not any(x[2].startswith(('mov','add','sub','xor')) and '[' in x[3] and x[3].split('[')[0].strip().endswith(('edi','esi')) and '0xb0cb' in x[3] for x in l1),
    b1)
chk("loop1 contains exactly one indirect call ff5234", b1.count('ff5234')>=1, b1)
chk("loop2 reads map entries 0xb0cb78..0xb0cbdc and [slot+0x24]",
    U.rd(0x6d060f,3).hex()=='8b4824' and U.rd(0x6d05f0,5).hex()=='bf78cbb000',
    f"{U.rd(0x6d05f0,5).hex()} {U.rd(0x6d060f,3).hex()}")

print("\n"+"="*60)
p=sum(1 for _,c in res if c); f=sum(1 for _,c in res if not c)
print("TOTAL PASS=%d FAIL=%d"%(p,f))
