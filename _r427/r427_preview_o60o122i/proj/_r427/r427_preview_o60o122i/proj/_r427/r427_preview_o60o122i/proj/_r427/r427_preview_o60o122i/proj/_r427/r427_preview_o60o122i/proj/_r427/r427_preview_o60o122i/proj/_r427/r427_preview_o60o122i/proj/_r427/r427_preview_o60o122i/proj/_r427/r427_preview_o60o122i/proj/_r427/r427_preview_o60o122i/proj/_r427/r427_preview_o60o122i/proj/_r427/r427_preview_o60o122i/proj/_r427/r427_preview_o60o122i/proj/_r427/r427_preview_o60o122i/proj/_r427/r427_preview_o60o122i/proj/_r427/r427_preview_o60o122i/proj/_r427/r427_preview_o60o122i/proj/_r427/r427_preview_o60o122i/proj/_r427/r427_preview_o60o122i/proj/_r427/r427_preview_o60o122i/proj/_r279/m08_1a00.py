# R279 main: 0x4e1a00 return semantics + identify 0xa8ef54's object class via slot 0x5c
import n_util as U
TEXT_LO,TEXT_HI=0x401000,0x401000+0x3df38d
RD_LO,RD_HI=U.SECS[1][1],U.SECS[1][1]+U.SECS[1][4]
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
print("== A. 0x4e1a00 control-flow: what does it return ==")
for a,b,m,o in U.txt(0x4e1a00,0x24):
    print(f"  {a:#08x} {b:<14s} {m} {o}")
chk("0x4e1a00 returns BOOL: eax in {0(from xor eax,eax),1(mov eax,1)}",
    U.rd(0x4e1a16,2).hex()=='33c0' and U.rd(0x4e1a19,5).hex()=='b801000000',
    f"0x4e1a16={U.rd(0x4e1a16,2).hex()} 0x4e1a19={U.rd(0x4e1a19,5).hex()}")
print("  => return value is a FLAG (does the chain contain a node with [node+0x1c]!=0),")
print("     NOT the node pointer as R278 recorded (取首个置位节点).")

print("\n== B. class of the object in global 0xa8ef54: which vtable has 0x5c slot = target of 0x4f4357 ==")
# 0x4f4357 ff515c -> call [edx+0x5c]; find candidate classes
print("  reader 0x4f434b..0x4f435a context: mov ecx,[0xa8ef54]; test; je; mov edx,[ecx]; call [edx+0x5c]")
# which classes have slot 23 (0x5c) nonzero and in .text?
cands=[]
va=RD_LO+4
while va+4<=RD_HI:
    col=U.u32(va-4)
    if col and U.u32(col+0xc) and U.u32(col+0x10) and U.in_text(U.u32(va) or 0):
        td=U.u32(col+0xc); n=U.rd(td+8,80); nb=U.u32(U.u32(col+0x10)+8)
        if n and n.startswith(b".?A") and nb is not None and nb<=40:
            L=0
            while True:
                v=U.u32(va+4*L)
                if v is None or not(TEXT_LO<=v<TEXT_HI): break
                L+=1
            if L>23: cands.append((va,n.split(b'\0')[0].decode('latin1'),U.u32(va+0x5c),L))
            va+=4*max(L,1); continue
    va+=4
print(f"  vtables with >=24 slots: {len(cands)}")
# the writer 0x4f443c stores esi; 0x4f446a stores result of call [edx+0x24]
chk("CONSUMER 0x4f4357 call [edx+0x5c] then 0x4f435a test eax,eax -> slot 0x5c result used as BOOL",
    U.rd(0x4f4357,2).hex()=='ff52' and U.rd(0x4f435a,2).hex()=='85c0',
    f"{U.rd(0x4f4357,3).hex()} / {U.rd(0x4f435a,2).hex()}")
chk("0x4f434b-0x4f4353 loads 0xa8ef54 then null-tests before the 0x5c call",
    U.rd(0x4f434b,6).hex()=='8b0d54efa800' and U.rd(0x4f4351,2).hex()=='85c9' and U.rd(0x4f4353,2).hex()=='743f',
    f"{U.rd(0x4f434b,6).hex()} {U.rd(0x4f4351,2).hex()} {U.rd(0x4f4353,2).hex()}")
print("\n  writer 0x4f443c stores esi where esi = this of the function containing 0x4f443c")
for a,b,m,o in U.txt(0x4f42f0,0xb0):
    print(f"   {a:#08x} {b:<14s} {m} {o}")
    if a>0x4f4448: break
