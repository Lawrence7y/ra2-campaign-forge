import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
# A1: entry prefix claim (4x90 at 0x6d067c..0x6d067f, pad after ret)
pre=rd(0x6d067c,4); ck("A: 0x6d067c..0x6d067f = 90*4", pre==b"\x90\x90\x90\x90", pre.hex())
ck("A: 0x6d0678..0x6d067b not 0x90", rd(0x6d0678,4)!=b"\x90"*4, rd(0x6d0678,4).hex())
ck("A: 0x6d09b6.. = 90*6", rd(0x6d09b6,6)==b"\x90"*6, rd(0x6d09b6,6).hex())
ck("A: ret 8 at 0x6d09b3", rd(0x6d09b3,3)==b"\xc2\x08\x00", rd(0x6d09b3,3).hex())
# A2: body instruction count excluding ret
ins=[]; a=0x6d0680
while a<0x6d09b3:
    i=next(D.disasm(rd(a,16),a)); ins.append(i); a+=i.size
ck("A: 228 insns before ret", len(ins)==228, "%d"%len(ins))
ck("A: last before ret = pop ebx @0x6d09b2", ins[-1].address==0x6d09b2 and ins[-1].mnemonic=="pop", "%08x %s"%(ins[-1].address,ins[-1].mnemonic))
# A3: 0x80d6..0x80ef gate
ck("A: 0x6d0708 cmp 0x80d6 / jl 0x6d083d", "0x80d6" in list(D.disasm(rd(0x6d0708,10),0x6d0708))[0].op_str)
# A4: 0x80f0 body calls 0x750920 twice
calls=[i.operands[0].imm for i in D.disasm(rd(0x6d0827,0x18c),0x6d0827) if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM]
ck("A: 0x750920 appears twice in 0x80f0/0x80f1 bodies", calls.count(0x750920)==2, str([hex(c) for c in calls]))
# A5: 0x731a50 driven by flag byte [eax+0x2d]
seg=list(D.disasm(rd(0x6d0782,0x40),0x6d0782))
ck("A: 0x6d07ab mov cl,[eax+0x2d] then je/call 0x731a50 & 0x731a70", any("0x2d" in i.op_str for i in seg) and 0x731a50 in calls[:0]+[x.operands[0].imm for x in D.disasm(rd(0x6d0782,0x60),0x6d0782) if x.mnemonic=="call"])
# B1: slot2 counts 39/2/5/1
def rd32(v):
    b=rd(v,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    if not td: return None
    o=r2o(td+8); e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
cnt={"A":0,"B":0,"C":0,"base":0}; ids=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    n=rtti(vt); s2=rd32(vt+8)
    b=list(D.disasm(rd(s2,60),s2))[:14]
    if n==".?AVCommandClass@@": cnt["base"]+=1; continue
    if any(i.mnemonic=="push" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x1000<i.operands[0].imm<0x3000 for i in b):
        tid=[i.operands[0].imm for i in b if i.mnemonic=="push" and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x1000<i.operands[0].imm<0x3000][0]
        ids.append(tid)
        if len(b)>=10 and b[0].mnemonic=="mov" and "ecx + 4" in b[0].op_str: cnt["C"]+=1
        else: cnt["A"]+=1
    else: cnt["B"]+=1
ck("B: 39 plain-TXT + 5 Team + 2 wide + 1 base = 47", (cnt["A"],cnt["C"],cnt["B"],cnt["base"])==(39,5,2,1), str(cnt))
ck("B: 44 TXT ids, all distinct", len(ids)==44 and len(set(ids))==44, "%d/%d"%(len(ids),len(set(ids))))
# B2: wide strings
ck("B: 0x82794c utf16 'Game sync logging'", rd(0x82794c,36).decode('utf-16le','replace').startswith("Game sync logging"))
ck("B: 0x8278c0 utf16 'Multiplayer debug info'", rd(0x8278c0,48).decode('utf-16le','replace').startswith("Multiplayer debug info"))
ck("B: 0x825fb8 ascii D:\\ra2mdpost\\Init.CPP", rd(0x825fb8,21)==b"D:\\ra2mdpost\\Init.CPP" and rd(0x825fb8+21,1)==b"\x00")
# B3: Team key strings
for a,s in ((0x826f94,"TXT_CREATE_TEAM"),(0x8270e8,"TXT_SELECT_TEAM"),(0x827148,"TXT_ADD_SELECT_TEAM"),(0x8271b0,"TXT_CENTER_TEAM"),(0x827204,"TXT_TAUNT_NUMBER")):
    b=DATA[r2o(a):r2o(a)+len(s)]
    ck("B: %08x = %s"%(a,s), b.decode()==s, b.decode())
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
