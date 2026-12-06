import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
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
rows=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    n=rtti(vt).replace(".?AV","").replace("@@","")
    s8=rd32(vt+32); b=body(s8)
    tg=[i.operands[0].imm for i in b if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    rows.append((n,vt,s8,len(b),tg[0] if tg else None,s8 in [0x4c9150]))
triv=[r for r in rows if r[4] and r[3]<=3]
gated=[r for r in rows if r[4] and r[3]>3]
own=[r for r in rows if not r[4]]
print("总 vtable 行=%d  转发=%d（纯 call+ret4 = %d，带前置判定 = %d）  自身体=%d"%(len(rows),len(triv)+len(gated),len(triv),len(gated),len(own)))
print()
print("序号 类名                             vtable    槽8        体长  槽8目标    形态")
for i,(n,vt,s8,ln,tg,isbase) in enumerate(sorted(rows,key=lambda r:r[1])):
    form = "自身体" if not tg else ("纯转发" if ln<=3 else "门禁转发")
    print("%2d  %-32s %08x  %08x  %3d  %s  %s"%(i+1,n,vt,s8,ln,("%08x"%tg) if tg else "    -   ",form))
print()
print("自身体 23 类：", " ".join(sorted(r[0].replace("CommandClass","") for r in own)))
print()
print("门禁转发 10 类：", " ".join(sorted("%s(%d)"%(r[0].replace("CommandClass",""),r[3]) for r in gated)))
