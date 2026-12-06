import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=0
def ck(n,c,d=""):
    global P
    if c: P+=1
    print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
ins=list(D.disasm(rd(0x6d0680,0x340),0x6d0680))
print("== dispatcher id branches (全) ==")
i=0
rows=[]
while i<len(ins):
    s=ins[i]
    if s.mnemonic=="cmp" and s.op_str.startswith("eax,"):
        k=s.op_str.split(",",1)[1].strip()
        # find call within next 4
        for j in range(i+1,min(i+5,len(ins))):
            if ins[j].mnemonic=="call":
                rows.append((s.address,k,ins[j].address,ins[j].op_str)); break
        else:
            rows.append((s.address,k,None,"(no call)"))
    i+=1
for a,k,ca,co in rows: print("%08x cmp eax,%-24s -> %-10s %s"%(a,k,("%08x"%ca if ca else "-"),co))
ck("dispatcher has 8 cmp-eax branches", len(rows)==8, "n=%d"%len(rows))
# handler entry conventions
HS={0x730af0:"Deploy",0x730d60:"Guard",0x730ea0:"Stop",0x730f30:"AllToCheer",0x730fe0:"Scatter",
 0x731060:"CreateTeam",0x7311c0:"SelectTeam",0x7313a0:"CenterTeam",0x7314c0:"AddTeam",0x7315a0:"CenterBase",
 0x7318f0:"Alliance",0x731a10:"Delete",0x731a30:"Beacon",0x731a70:"PlanningMode",0x732280:"CombatantSelect",
 0x732cc0:"TypeSelect",0x733380:"HealthNav",0x7336c0:"VeterancyNav",0x734120:"CenterREvent",
 0x7342a0:"SetStructureTab",0x7342b0:"SetDefenseTab",0x7350c0:"Taunt",0x735120:"MultiplayerSync"}
print("\n== handler ecx convention ==")
ecxthis=[]; ecxint=[]; ecxnone=[]
for h,n in sorted(HS.items()):
    b=list(D.disasm(rd(h,24),h))[:6]
    txt=" ; ".join("%s %s"%(x.mnemonic,x.op_str) for x in b)
    if any(x.mnemonic=="mov" and x.op_str.endswith(", ecx") for x in b): ecxthis.append(n)
    elif any("ecx" in x.op_str and x.mnemonic not in ("push",) for x in b): ecxint.append((n,txt))
    else: ecxnone.append(n)
print("ecx saved as object (mov r,ecx):",len(ecxthis),ecxthis)
print("ecx used as integer/other:",len(ecxint))
for n,t in ecxint: print("   %-16s %s"%(n,t))
print("ecx not read in first 6:",len(ecxnone),ecxnone)
print("PASS=%d"%P)
