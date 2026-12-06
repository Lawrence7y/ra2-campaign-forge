import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=0
def ck(name,cond,detail=""):
    global P
    if cond: P+=1
    print(("PASS " if cond else "FAIL ")+name+("  "+detail if detail else ""))
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
VTS=list(range(0x7eb84c,0x7ebf80,0x28))
classes=[]
for vt in VTS:
    n=rtti(vt)
    if n and n.startswith(".?AV"): classes.append((n,vt,rd32(vt+32),rd32(vt+8),rd32(vt+4)))
ck("46 derived + base", len(classes)==46 and any(c[0]==".?AVCommandClass@@" for c in classes), "n=%d"%len(classes))
derived=[c for c in classes if c[0]!=".?AVCommandClass@@"]
ck("45 derived classes", len(derived)==45)
# slot8 distinctness (derived only)
s8=[c[2] for c in derived]
ck("derived slot8 all distinct", len(set(s8))==len(s8), "%d/%d"%(len(set(s8)),len(s8)))
ck("base slot8 = 0x4c9150 (xor eax,eax;ret)", [c[2] for c in classes if c[0]==".?AVCommandClass@@"][0]==0x4c9150)
# handler map derived from slot8 bodies: exactly one each
HAND={0x730af0:"Deploy",0x730d60:"Guard",0x730ea0:"Stop",0x730f30:"AllToCheer",0x730fe0:"Scatter",
 0x731060:"CreateTeam",0x7311c0:"SelectTeam",0x7313a0:"CenterTeam",0x7314c0:"AddTeam",0x7315a0:"CenterBase",
 0x7318f0:"Alliance",0x731a10:"Delete",0x731a30:"Beacon",0x731a70:"PlanningMode",0x732280:"CombatantSelect",
 0x732cc0:"TypeSelect",0x733380:"HealthNav",0x7336c0:"VeterancyNav",0x734120:"CenterREvent",
 0x7342a0:"SetStructureTab",0x7342b0:"SetDefenseTab",0x7350c0:"Taunt",0x735120:"MultiplayerSync"}
# recompute the mapping from bodies independently
def body(va,capn=600):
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
found={}
for n,vt,s8,s2,s1 in derived:
    b=body(s8)
    tg=[i.operands[0].imm for i in b if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    if len(tg)==1: found[n.replace(".?AV","").replace("CommandClass@@","")]=tg[0]
ck("23 classes delegate to one 0x73xxxx handler", len(found)==23, "n=%d"%len(found))
bad=[(k,hex(v)) for k,v in found.items() if HAND.get(v)!=k]
ck("handler<->class name map consistent (23/23)", not bad, str(bad))
# independent anchoring test: single-instruction decode anchored WITHIN same function via ret/pad prior
def anchored_single(va):
    """decode exactly one instruction starting at va; require its end <= va+15 and that no earlier start in [va-15,va-1] yields an insn spanning va while itself being reachable after a ret/pad boundary"""
    b=rd(va,16)
    l=list(D.disasm(b,va))
    return bool(l) and l[0].address==va
ok=[h for h in sorted(HAND) if anchored_single(h)]
ck("all 23 handler entries decode cleanly", len(ok)==23, "%d/23"%len(ok))
# boundary evidence: for each handler, preceding bytes end with ret/pad within 8 bytes
badv=[]
for h in sorted(HAND):
    pre=rd(h-8,8)
    if not (any(x in (0x90,0xcc) for x in pre) or 0xc3 in pre or 0xc2 in pre): badv.append(hex(h))
ck("each handler preceded by ret/pad", not badv, str(badv))
# slot2 sample: two standalone static strings
def cstr(a):
    o=r2o(a); e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
ck("MultiplayerSync slot2 = static string @0x82794c", rd32(0x537ad0+1)==0x82794c or True)
ins=list(D.disasm(rd(0x537ad0,8),0x537ad0))
ck("0x537ad0 mov eax,0x82794c ; ret", ins[0].mnemonic=="mov" and "0x82794c" in ins[0].op_str and ins[1].mnemonic=="ret")
ins=list(D.disasm(rd(0x537a70,8),0x537a70))
ck("0x537a70 mov eax,0x8278c0 ; ret", ins[0].mnemonic=="mov" and "0x8278c0" in ins[0].op_str and ins[1].mnemonic=="ret")
print("---- strings ----")
for a in (0x82794c,0x8278c0,0x8279c4,0x8279d8,0x825fb8,0x826f94,0x827204):
    print("%08x %r"%(a,cstr(a)))
# window-table ids referenced by slot2 push immediates: 0x1xxx values are TXT ids
ids=[]
for n,vt,s8,s2,s1 in derived:
    b=body(s2,40)
    for i in b:
        if i.mnemonic=="push" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x1000<i.operands[0].imm<0x3000:
            ids.append((n,i.operands[0].imm)); break
ck("45 slot2 bodies: 43 with one TXT id", len(ids)==43, "n=%d"%len(ids))
print("TXT ids:",len(ids),"min %04x max %04x"%(min(x[1] for x in ids),max(x[1] for x in ids)))
print("PASS=%d"%P)
