import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
PAD={0x90,0xcc}
def walk(va,capn=800):
    out=[]; a=va; seen=set()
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
# map target -> classes calling it, and position
sites=collections.defaultdict(list)
for n,vt,s8 in cls:
    body=walk(s8)
    for idx,i in enumerate(body):
        if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM:
            t=i.operands[0].imm
            if 0x730000<=t<0x740000: sites[t].append((n,s8,idx,len(body)))
with open("_r287b/handler_bodies.txt","w") as f:
    for t in sorted(sites):
        f.write("\n########## HANDLER %08x  called-by %d class(es) ==========\n"%(t,len(sites[t])))
        for n,s8,idx,tot in sites[t]:
            f.write("   caller %-38s slot8=%08x insn#%d/%d\n"%(n,s8,idx,tot))
        b=walk(t)
        f.write("   BODY %d insns\n"%(len(b)))
        for ins in b:
            f.write("   %08x: %-24s %s %s\n"%(ins.address," ".join("%02x"%x for x in ins.bytes),ins.mnemonic,ins.op_str))
print("handlers:",len(sites))
# summary: interval of handler addresses, spacing
ks=sorted(sites)
for t in ks:
    b=walk(t)
    print("%08x n=%3d first=%s %s | last=%s %s | callers=%s"%(t,len(b),b[0].mnemonic,b[0].op_str,b[-1].mnemonic,b[-1].op_str,
        ",".join(sorted(set(x[0].replace(".?AV","").replace("CommandClass@@","") for x in sites[t])))))
