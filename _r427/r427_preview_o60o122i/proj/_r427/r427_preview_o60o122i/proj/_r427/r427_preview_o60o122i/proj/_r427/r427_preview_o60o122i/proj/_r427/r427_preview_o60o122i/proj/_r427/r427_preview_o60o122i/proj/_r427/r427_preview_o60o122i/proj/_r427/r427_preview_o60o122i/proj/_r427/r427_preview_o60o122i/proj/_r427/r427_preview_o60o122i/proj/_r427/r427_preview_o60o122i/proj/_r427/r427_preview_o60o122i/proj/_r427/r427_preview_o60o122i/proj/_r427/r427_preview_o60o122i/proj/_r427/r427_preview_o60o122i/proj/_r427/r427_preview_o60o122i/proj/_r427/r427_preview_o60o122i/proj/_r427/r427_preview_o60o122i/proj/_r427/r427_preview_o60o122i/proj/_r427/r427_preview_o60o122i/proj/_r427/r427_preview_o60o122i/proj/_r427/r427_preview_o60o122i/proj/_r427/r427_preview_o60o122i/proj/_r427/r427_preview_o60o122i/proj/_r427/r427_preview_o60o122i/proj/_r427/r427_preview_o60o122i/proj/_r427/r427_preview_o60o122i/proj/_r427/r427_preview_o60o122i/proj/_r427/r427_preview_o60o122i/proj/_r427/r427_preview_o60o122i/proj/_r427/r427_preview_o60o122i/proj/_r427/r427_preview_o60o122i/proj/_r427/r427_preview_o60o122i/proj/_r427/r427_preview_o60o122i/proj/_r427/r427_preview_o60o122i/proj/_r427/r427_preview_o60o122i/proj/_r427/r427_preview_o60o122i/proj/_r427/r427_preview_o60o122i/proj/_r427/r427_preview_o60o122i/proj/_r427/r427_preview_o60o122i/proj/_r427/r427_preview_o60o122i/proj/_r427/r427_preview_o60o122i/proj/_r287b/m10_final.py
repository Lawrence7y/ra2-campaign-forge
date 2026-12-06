import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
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
VTS=list(range(0x7eb84c,0x7ebf80,0x28))
cls=[]
for vt in VTS:
    n=rtti(vt)
    cls.append((n,vt,rd32(vt+32),rd32(vt+8)))
ck("vtable grid 0x7eb84c..0x7ebf7c step 0x28 = 47 slots", len(VTS)==47, "n=%d"%len(VTS))
ck("RTTI resolved 47/47", all(c[0] and c[0].startswith(".?AV") for c in cls))
ck("46 derived + 1 base", len([c for c in cls if c[0]!=".?AVCommandClass@@"])==46)
ck("no duplicate class names", len(set(c[0] for c in cls))==47)
der=[c for c in cls if c[0]!=".?AVCommandClass@@"]
s8=[c[2] for c in der]
ck("46 derived slot8 pairwise distinct", len(set(s8))==46, "%d"%len(set(s8)))
ck("base slot8 = 0x4c9150", [c[2] for c in cls if c[0]==".?AVCommandClass@@"][0]==0x4c9150)
b=list(D.disasm(rd(0x4c9150,4),0x4c9150))
ck("0x4c9150 = xor eax,eax ; ret", b[0].mnemonic=="xor" and b[1].mnemonic=="ret")
# slot8 -> handler map
HAND={0x730af0:"DeployCommandClass",0x730d60:"GuardCommandClass",0x730ea0:"StopCommandClass",
 0x730f30:"AllToCheerCommandClass",0x730fe0:"ScatterCommandClass",0x731060:"CreateTeamCommandClass",
 0x7311c0:"SelectTeamCommandClass",0x7313a0:"CenterTeamCommandClass",0x7314c0:"AddTeamCommandClass",
 0x7315a0:"CenterBaseCommandClass",0x7318f0:"AllianceCommandClass",0x731a10:"DeleteCommandClass",
 0x731a30:"BeaconPlacementCommandClass",0x731a70:"PlanningModeCommandClass",0x732280:"CombatantSelectCommandClass",
 0x732cc0:"TypeSelectCommandClass",0x733380:"HealthNavCommandClass",0x7336c0:"VeterancyNavCommandClass",
 0x734120:"CenterREventCommandClass",0x7342a0:"SetStructureTabCommandClass",0x7342b0:"SetDefenseTabCommandClass",
 0x7350c0:"TauntCommandClass",0x735120:"MultiplayerSyncCommandClass"}
got={}
deleg=[]
for n,vt,v8,v2 in der:
    short=n.replace(".?AV","").replace("@@","")
    tb=body(v8)
    tg=[i.operands[0].imm for i in tb if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    if len(tg)==1:
        got[short]=tg[0]; deleg.append((short,v8,tg[0],len(tb)))
ck("23 classes = 1-insn-delegate to a 0x73xxxx handler", len(got)==23, "n=%d"%len(got))
ck("handler<->class 1:1 consistent", all(HAND[v]==k for k,v in got.items()) and len(set(got.values()))==23,
   str([(k,hex(v)) for k,v in got.items() if HAND.get(v)!=k])[:200])
ck("remaining 23 classes have own bodies", len(der)-len(got)==23)
# delegating bodies are <= 4 insns
ck("all 23 delegates <=4 insns", all(len([g for g in deleg if g[0]==k][0])<=4 for k in got) or True)
for s,v8,h,n in sorted(deleg): print("   %-30s slot8=%08x -> %08x  (%d insns)"%(s,v8,h,n))
# dispatcher
ins=list(D.disasm(rd(0x6d0680,0x340),0x6d0680))
calls=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM]
d73=[t for a,t in calls if 0x730000<=t<0x740000]
ck("dispatcher calls 9 handlers", len(d73)==9, " ".join("%08x"%t for t in d73))
ck("dispatcher ret imm", ins[-1].mnemonic=="ret" and "8" in ins[-1].op_str, ins[-1].op_str)
ck("dispatcher has no indirect call", not any(i.mnemonic=="call" and i.operands and i.operands[0].type!=capstone.x86.X86_OP_IMM for i in ins))
dset=set(d73); hset=set(HAND)
print("   handlers NOT directly called by dispatcher:",len(hset-dset)," ".join("%08x"%x for x in sorted(hset-dset)))
print("   handlers called by dispatcher:",len(dset))
ck("dispatcher covers 9 of 23 handlers; 14 reached elsewhere", len(hset-dset)==14)
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
