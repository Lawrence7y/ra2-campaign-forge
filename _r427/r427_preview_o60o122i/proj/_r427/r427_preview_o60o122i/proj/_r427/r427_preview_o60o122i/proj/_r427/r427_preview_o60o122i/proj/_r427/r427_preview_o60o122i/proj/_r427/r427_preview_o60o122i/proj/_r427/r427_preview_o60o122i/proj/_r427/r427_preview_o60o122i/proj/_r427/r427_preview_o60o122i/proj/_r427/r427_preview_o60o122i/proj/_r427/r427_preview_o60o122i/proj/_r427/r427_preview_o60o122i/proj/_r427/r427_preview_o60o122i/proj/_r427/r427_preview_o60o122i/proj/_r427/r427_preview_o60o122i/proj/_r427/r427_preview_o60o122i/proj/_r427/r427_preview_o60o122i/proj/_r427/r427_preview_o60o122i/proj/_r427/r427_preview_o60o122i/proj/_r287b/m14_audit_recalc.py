import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
P=[];F=[]
def ck(n,c,d=""):
    (P if c else F).append(n); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""))
def rd32(v):
    b=rd(v,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
print("== 审计 A9 争议根因：CenterView 的槽1 与 槽2 ==")
for nm,off in (("slot1",4),("slot2",8)):
    f=rd32(0x7ebb1c+off)
    ins=list(D.disasm(rd(f,32),f))[:6]
    print("  %s=%08x  %s"%(nm,f," ; ".join(i.mnemonic+" "+i.op_str for i in ins)))
ck("审计读的是槽 2（+8）而槽 1（+4）另有静态名体", rd32(0x7ebb1c+8)==0x536e40 and rd32(0x7ebb1c+4)==0x536e30)
ck("CenterView 槽1 返回静态 ASCII 'CenterView'", rd(0x8274e0,11)==b"CenterView\x00")
ck("CenterView 槽2 是 push TXT 模板体", "push" in list(D.disasm(rd(0x536e40,24),0x536e40))[0].mnemonic)
print()
print("== A3/A4 复算：转发定义 = 体内出现 call 0x73xxxx（任意位置） ==")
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
fwd=[]; own=[]
for vt in range(0x7eb84c,0x7ebf80,0x28):
    col=rd32(vt-4); td=rd32(col+12) if col else None
    o=r2o(td+8); e=DATA.find(b"\0",o); n=DATA[o:e].decode('latin1')
    if n==".?AVCommandClass@@": continue
    s8=rd32(vt+32)
    tg=[i.operands[0].imm for i in body(s8) if i.mnemonic=="call" and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM and 0x730000<=i.operands[0].imm<0x740000]
    (fwd if tg else own).append((n,vt,s8,tg))
ck("转发类 23 个 / 自身体类 23 个", len(fwd)==23 and len(own)==23, "%d / %d"%(len(fwd),len(own)))
ck("23 个转发目标互异", len(set(t for _,_,_,tgs in fwd for t in tgs))==23)
print()
print("== A7 复算：间接 call 逐条 op_str 级比对 ==")
ins=list(D.disasm(rd(0x6d0680,0x334),0x6d0680))
ind=[(i.address,i.op_str) for i in ins if i.mnemonic=="call" and i.operands and i.operands[0].type!=capstone.x86.X86_OP_IMM]
exp=[(0x6d06ba,"dword ptr [eax + 0x38]"),(0x6d0883,"dword ptr [edx + 0x34]"),(0x6d08c8,"dword ptr [edx + 0x30]"),
     (0x6d08e6,"dword ptr [eax + 0x38]"),(0x6d0932,"dword ptr [edx + 0x34]"),(0x6d095e,"dword ptr [eax + 0x38]")]
ck("6 处间接 call 站点+寻址式逐条一致", ind==exp, str(ind))
print()
print("== A8 复算：全局 id 分支 8 处，其中 6 处直连 handler ==")
allsites=[(i.address,i.op_str) for i in ins if i.mnemonic=="cmp" and "dword ptr [0xb0c" in i.op_str]
ck("cmp eax,[0xb0cXXX] 共 8 处", len(allsites)==8, str(len(allsites)))
ck("其中 0xb0cd28 两处是区间上界（无 handler 直连）", sum(1 for a,s in allsites if "0xb0cd28" in s)==2)
print()
print("PASS=%d FAIL=%d"%(len(P),len(F)))
if F: print("FAILED:",F)
