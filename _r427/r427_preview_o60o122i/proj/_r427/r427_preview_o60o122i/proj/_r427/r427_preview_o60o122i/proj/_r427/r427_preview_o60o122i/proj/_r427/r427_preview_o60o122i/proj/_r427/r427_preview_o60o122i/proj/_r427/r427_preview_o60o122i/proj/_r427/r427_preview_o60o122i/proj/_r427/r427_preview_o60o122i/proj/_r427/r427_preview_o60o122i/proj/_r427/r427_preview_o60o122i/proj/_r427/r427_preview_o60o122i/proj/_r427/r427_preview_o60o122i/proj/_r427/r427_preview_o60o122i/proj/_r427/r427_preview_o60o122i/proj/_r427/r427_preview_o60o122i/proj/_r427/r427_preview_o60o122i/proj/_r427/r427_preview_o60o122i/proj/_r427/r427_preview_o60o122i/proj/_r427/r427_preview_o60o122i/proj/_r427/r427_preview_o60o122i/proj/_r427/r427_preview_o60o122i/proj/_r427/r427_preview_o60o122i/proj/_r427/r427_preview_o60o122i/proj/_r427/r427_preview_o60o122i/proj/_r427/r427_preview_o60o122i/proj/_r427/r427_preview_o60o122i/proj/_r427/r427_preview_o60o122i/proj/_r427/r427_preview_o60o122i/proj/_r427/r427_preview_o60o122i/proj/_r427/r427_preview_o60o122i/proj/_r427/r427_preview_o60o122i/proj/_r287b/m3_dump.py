import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
PAD={0x90,0xcc}
def walk(va,capn=600):
    out=[]; a=va
    while len(out)<capn:
        b=rd(a,16)
        if not b: break
        ins=None
        for i in D.disasm(b,a): ins=i; break
        if ins is None: break
        if out and ins.bytes[0] in PAD and all(x in PAD for x in rd(a,8)): break
        out.append(ins); a+=ins.size
        if ins.mnemonic.startswith("ret"): break
        if ins.mnemonic=="jmp":
            tgt=ins.operands[0].imm if ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM else None
            if tgt is None or tgt<va: break
    return out
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
cls=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    n=rtti(vt)
    if n and n.startswith(".?AV"): cls.append((n,vt,rd32(vt+32)))
with open("_r287b/slot8_bodies.txt","w") as f:
    for n,vt,s8 in cls:
        f.write("\n===== %s  vt=%08x  slot8=%08x =====\n"%(n,vt,s8))
        for ins in walk(s8):
            f.write("%08x: %-24s %s %s\n"%(ins.address," ".join("%02x"%b for b in ins.bytes),ins.mnemonic,ins.op_str))
        f.write("CALLS: "+" ".join("%08x"%t for t in sorted({i.operands[0].imm for i in walk(s8) if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM}))+"\n")
# handler family census
tset=collections.Counter()
for n,vt,s8 in cls:
    for i in walk(s8):
        if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
            t=i.operands[0].imm
            if 0x730000<=t<0x740000: tset[t]+=1
print("== 0x73xxxx targets from slot8 bodies ==")
for t,k in sorted(tset.items()): print("%08x  x%d  %s"%(t,k,sec_of(t)))
open("_r287b/handlers.txt","w").write("\n".join("%08x\t%d"%(t,k) for t,k in sorted(tset.items())))
print("total",len(tset))
