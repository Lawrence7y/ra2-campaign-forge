import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
def body(va,capn=700):
    out=[]; a=va
    while len(out)<capn:
        b=rd(a,16)
        if not b: break
        ins=None
        for i in D.disasm(b,a): ins=i; break
        if ins is None: break
        if out and ins.bytes[0] in (0x90,0xcc) and all(x in (0x90,0xcc) for x in rd(a,8)): break
        out.append(ins); a+=ins.size
        if ins.mnemonic.startswith("ret"): break
        if ins.mnemonic=="jmp":
            t=ins.operands[0].imm if ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM else None
            if t is None or t<va: break
    return out
cls=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    cls.append((rtti(vt),vt,rd32(vt+32),rd32(vt+8)))
der=[c for c in cls if c[0]!=".?AVCommandClass@@"]
ck("47 vtable slots / 46 derived / 1 base", len(cls)==47 and len(der)==46)
ck("46 derived slot8 distinct", len(set(c[2] for c in der))==46)
HAND={"DeployCommandClass":0x730af0,"GuardCommandClass":0x730d60,"StopCommandClass":0x730ea0,
 "AllToCheerCommandClass":0x730f30,"ScatterCommandClass":0x730fe0,"CreateTeamCommandClass":0x731060,
 "SelectTeamCommandClass":0x7311c0,"CenterTeamCommandClass":0x7313a0,"AddTeamCommandClass":0x7314c0,
 "CenterBaseCommandClass":0x7315a0,"AllianceCommandClass":0x7318f0,"DeleteCommandClass":0x731a10,
 "BeaconPlacementCommandClass":0x731a30,"PlanningModeCommandClass":0x731a70,"CombatantSelectCommandClass":0x732280,
 "TypeSelectCommandClass":0x732cc0,"HealthNavCommandClass":0x733380,"VeterancyNavCommandClass":0x7336c0,
 "CenterREventCommandClass":0x734120,"SetStructureTabCommandClass":0x7342a0,"SetDefenseTabCommandClass":0x7342b0,
 "TauntCommandClass":0x7350c0,"MultiplayerSyncCommandClass":0x735120}
got={}
for n,vt,v8,v2 in der:
    short=n.replace(".?AV","").replace("@@","")
    tg=[i.operands[0].imm for i in body(v8) if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    if len(tg)==1: got[short]=tg[0]
ck("23 of 46 delegate to exactly one 0x73xxxx", len(got)==23, "%d"%len(got))
ck("23 delegates match expected handler per class", all(HAND[k]==v for k,v in got.items()), str([k for k in got if HAND[k]!=got[k]]))
# dispatcher bounded
ins=[]; a=0x6d0680
while a<=0x6d09b3:
    b=rd(a,16); i=None
    for x in D.disasm(b,a): i=x; break
    ins.append(i); a+=i.size
ck("dispatcher body 0x6d0680..0x6d09b3 bounded by ret imm", ins[-1].mnemonic=="ret" and ins[-1].op_str.strip()=="8", "%08x %s %s"%(ins[-1].address,ins[-1].mnemonic,ins[-1].op_str))
c=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
ck("dispatcher 15 distinct 0x73xxxx direct calls", len(c)==15 and len(set(t for _,t in c))==15, "%d/%d"%(len(c),len(set(t for _,t in c))))
ds=set(t for _,t in c); hs=set(got.values())
ck("dispatcher reaches 9 of the 23 slot8 handlers", len(ds&hs)==9, " ".join("%08x"%x for x in sorted(ds&hs)))
print("   dispatcher-only targets (not a slot8 handler):", " ".join("%08x"%x for x in sorted(ds-hs)))
print("   slot8 handlers not directly called by dispatcher (%d): %s"%(len(hs-ds)," ".join("%08x"%x for x in sorted(hs-ds))))
ind=[i for i in ins if i.mnemonic=="call" and i.operands and i.operands[0].type!=capstone.x86.X86_OP_IMM]
ck("dispatcher has 6 indirect vtable calls ([+0x38]/[+0x34]/[+0x30])", len(ind)==6, " ".join(i.op_str for i in ind))
# id branches with globals
gb=[]
for k,i in enumerate(ins):
    if i.mnemonic=="cmp" and "dword ptr [0xb0c" in i.op_str:
        for j in range(k+1,min(k+5,len(ins))):
            if ins[j].mnemonic=="call": gb.append((i.address,int(i.op_str.split("[")[1].rstrip("]"),16),ins[j].operands[0].imm)); break
ck("6 global-id branches with direct handler call", len(gb)==6, " ".join("%08x:[%08x]->%08x"%x for x in gb))
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
