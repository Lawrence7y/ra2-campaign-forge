import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
PAD={0x90,0xcc}
def walk(va,capn=200):
    out=[]; a=va
    while len(out)<capn:
        b=rd(a,16)
        if not b: break
        ins=None
        for i in D.disasm(b,a): ins=i; break
        if ins is None: break
        if out and ins.bytes[0] in PAD and all(x in PAD for x in rd(a,8)): break
        out.append(ins); a+=ins.size
        if ins.mnemonic.startswith("ret") or ins.mnemonic=="jmp": break
    return out
def rtti(vt):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    if not td: return None
    o=r2o(td+8)
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:e].decode('latin1')
for vt in range(0x7eb84c,0x7ebf80,0x28):
    n=rtti(vt)
    if not n: continue
    s2=rd32(vt+8)
    b=walk(s2)
    txt=""
    # detect static string return: mov eax, imm ; ret
    if len(b)==2 and b[0].mnemonic=="mov" and "eax" in b[0].op_str:
        try: t=int(b[0].op_str.split(",")[1].strip(),16)
        except Exception: t=None
        if t:
            o=r2o(t)
            if o is not None:
                e=DATA.find(b"\0",o); txt=DATA[o:e][:60].decode('latin1')
    print("%-38s slot2=%08x n=%d %-28s str=%r"%(n,s2,len(b)," ".join(i.mnemonic+" "+i.op_str for i in b)[:28],txt))
