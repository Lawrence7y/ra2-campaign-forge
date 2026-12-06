# R279 main: the 0x842838 tip-string table -> 13 entries; maps to command names; and 0xf0/0xf1 sentinels
import n_util as U
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
print("== tip string table 0x842838 ==")
S=[]; a=0x842838
while True:
    b=U.rd(a,64)
    if not b: break
    j=b.find(b'\0')
    if j<=0: break
    s=b[:j].decode('latin1')
    S.append((a,s)); a+= ((j+1+3)//4)*4
    if a>0x8428e8: break
for a,s in S: print(f"  {a:#08x} {s}")
chk("13 tip entries 0x842838..0x8428dc", len(S)==13, str(len(S)))
names=[s.split(':')[1] for _,s in S]
print("  names:", names)
CMD=["Team01","Team02","Team03","TypeSelect","Deploy","AttackMove","Guard","Beacon","Stop","PlanningMode","Cheer"]
print("  R286 command name table (11):", CMD)
common=[n for n in names if n in CMD]
print("  tip names intersecting the 11 command names:", common)
chk("all 11 command names appear among tip names", all(c in names for c in CMD), str([c for c in CMD if c not in names]))
extra=[n for n in names if n not in CMD]
print("  tip-only names (not in the 11):", extra)
chk("tip table has exactly 2 extra names beyond the 11", len(extra)==2, str(extra))
print("\n== 0x842838 uses in 0x6d04f0: stored at [esp+0x20] then passed to 0x724730 / 0x724580 ==")
for a in (0x6d058f,0x6d0549,0x6d062f,0x6d065f):
    print(f"  {a:#08x}: {U.rd(a,10).hex()}")
chk("0x6d058f pushes... stores 0x842838 as dword", U.rd(0x6d058f,10).hex().startswith('c744242038288400'),
    U.rd(0x6d058f,10).hex())
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c in res if c),sum(1 for _,c in res if not c)))
