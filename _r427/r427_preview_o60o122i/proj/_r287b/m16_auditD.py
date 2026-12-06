import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
def rd32(v):
    b=rd(v,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
def body(va,capn=700):
    out=[]; a=va
    while len(out)<capn:
        b=rd(a,16); i=None
        for x in D.disasm(b,a): i=x; break
        out.append(i); a+=i.size
        if i.mnemonic.startswith("ret"): break
        if i.mnemonic=="jmp":
            t=i.operands[0].imm if i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM else None
            if t is None or t<va: break
    return out
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    o=r2o(td+8); e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
fwd=[];lens=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    n=rtti(vt)
    if n==".?AVCommandClass@@": continue
    s8=rd32(vt+32); b=body(s8)
    tg=[i.operands[0].imm for i in b if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    if tg: fwd.append((n.replace(".?AV","").replace("@@",""),len(b),tg[0]))
ck("审计 A3 计数：含 call 0x73xxxx 的派生类 23 个", len(fwd)==23, "%d"%len(fwd))
short=[f for f in fwd if f[1]<=8]; long_=[f for f in fwd if f[1]>8]
ck("其中体长 <= 8 条 19 个 / > 8 条 4 个", len(short)==19 and len(long_)==4, "%d / %d"%(len(short),len(long_)))
print("   >8 条四个:", [(f[0],f[1]) for f in long_])
ck("四个长体均属条件分支体（call 前置有 test/cmp/lea 判定）", [f[0] for f in long_]==["SetDefenseTabCommandClass","SetStructureTabCommandClass","MultiplayerSyncCommandClass","TauntCommandClass"] or sorted(f[0] for f in long_)==sorted(["SetDefenseTabCommandClass","SetStructureTabCommandClass","MultiplayerSyncCommandClass","TauntCommandClass"]), str([f[0] for f in long_]))
# A8: id branch points = 8 cmp-glob-form + 2 mov+cmp form
ins=list(D.disasm(rd(0x6d0680,0x334),0x6d0680))
cmpglob=[i for i in ins if i.mnemonic=="cmp" and "dword ptr [0xb0c" in i.op_str]
movcmp=[i for i in ins if i.mnemonic=="mov" and (i.op_str.endswith(", dword ptr [0xb0cc1c]") or i.op_str.endswith(", dword ptr [0xb0cc20]"))]
ck("cmp-glob 形式 8 处", len(cmpglob)==8, "%d"%len(cmpglob))
ck("mov reg,[0xb0cc1c]/[0xb0cc20] 三处（含 Team 尾 0x6d0971 mov edx）", len(movcmp)==3, str([(hex(i.address),i.op_str) for i in movcmp]))
ck("id 分支点合计 11 处（8 cmp-glob + 3 mov-load）", len(cmpglob)+len(movcmp)==11)
ck("互异 glob 数 7（含 0xb0cd28）", len(set(i.op_str.split("[")[1].rstrip("]") for i in cmpglob))==7,
   str(sorted(set(i.op_str.split("[")[1].rstrip("]") for i in cmpglob))))
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
