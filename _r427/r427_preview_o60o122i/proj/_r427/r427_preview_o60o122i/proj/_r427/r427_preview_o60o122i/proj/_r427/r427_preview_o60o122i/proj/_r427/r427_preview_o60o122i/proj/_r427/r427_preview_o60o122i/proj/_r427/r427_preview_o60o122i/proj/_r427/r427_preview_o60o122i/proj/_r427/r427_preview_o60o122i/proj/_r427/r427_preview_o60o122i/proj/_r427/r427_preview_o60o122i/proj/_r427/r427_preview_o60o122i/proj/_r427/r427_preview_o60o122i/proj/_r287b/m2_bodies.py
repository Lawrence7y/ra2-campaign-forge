import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
PAD={0x90,0xcc}
def walk(va,capn=500):
    """sequential decode until ret or jmp backward or padding; returns list of insn"""
    out=[]; a=va
    while len(out)<capn:
        b=rd(a,16)
        if not b: break
        ins=None
        for i in D.disasm(b,a):
            ins=i; break
        if ins is None: break
        # padding stop (only if first byte region is padding run >=4)
        if out and (ins.bytes[0] in PAD) and all(x in PAD for x in rd(a,8)): break
        out.append(ins); a+=ins.size
        if ins.mnemonic.startswith("ret") or ins.mnemonic=="iret": break
        if ins.mnemonic=="jmp":
            tgt=ins.operands[0].imm if ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM else None
            if tgt is None or tgt<va: break
    return out
VTS=[]
for vt in range(0x7eb84c,0x7ebf80,0x28): VTS.append(vt)
def rtti(vt):
    col=rd32(vt-4)
    if not col: return None
    td=rd32(col+12)
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
tab=[]
for vt in VTS:
    n=rtti(vt)
    if not n or not n.startswith(".?AV"): continue
    s8=rd32(vt+32)
    tab.append((n,vt,s8))
print("classes:",len(tab))
rows=[]
for n,vt,s8 in tab:
    body=walk(s8)
    calls=[]; gl=[]
    for ins in body:
        if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM:
            calls.append(ins.operands[0].imm)
        for op in ins.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                gl.append(op.mem.disp & 0xffffffff)
    rows.append((n,vt,s8,body,calls,gl))
    print("%-38s %08x slot8=%08x n=%3d calls=%d glob=%s"%(n,vt,s8,len(body),len(calls),
        " ".join("%08x"%g for g in gl)))
print()
print("== slot8 body sizes distinct ==")
c=collections.Counter(len(r[3]) for r in rows)
print(sorted(c.items()))
print("== shared call targets (count) ==")
cc=collections.Counter()
for r in rows:
    for t in set(r[4]): cc[t]+=1
for t,k in cc.most_common():
    print("%08x used-by %d classes"%(t,k))
