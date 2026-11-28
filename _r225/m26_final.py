import capstone,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
R=[]
def chk(n,c,e=''):
    R.append((n,c)); print(("  PASS " if c else "  FAIL ")+n+(("  "+str(e)) if e else ''))
print("=== 1. 0x7bdc0f : is it a +0xea or +0xe8 read? ===")
for i in md.disasm(data[f2o(0x7bdc00):f2o(0x7bdc20)],0x7bdc00):
    print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 2. ALL refs whose operand mentions +0xea (any size) ===")
TEXT_LO,TEXT_HI=0x401000,0x7e1000
addr=TEXT_LO; allr=[]
while addr<TEXT_HI:
    end=min(addr+0x10000,TEXT_HI)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        z=(i[3] or '').replace(' ','')
        if '+0xea]' in z: allr.append((i[0],i[1],i[2]+' '+(i[3] or '')))
    addr=end
for a,b,s in allr: print("   %08x %-16s %s"%(a,b,s))
print("   total +0xea refs (any size): %d"%len(allr))
by=[x for x in allr if x[2].startswith(('mov al','mov cl','mov dl','test byte','or byte','and byte'))]
chk("byte-form +0xea refs == 10", len(by)==10, len(by))
print()
print("=== 3. the double-block context at 0x6660a0..0x6660c0 ===")
for i in md.disasm(data[f2o(0x666098):f2o(0x6660c4)],0x666098):
    print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 4. 0x7be940 is reached only from the 0x77c slot targets ===")
import struct
txt=data[f2o(TEXT_LO):f2o(TEXT_HI)]
hits=[0x401000+o for o in range(len(txt)-5) if txt[o] in (0xe8,0xe9) and 0x401000+o+5+struct.unpack('<i',txt[o+1:o+5])[0]==0x7be940]
print("   rel32 callers of 0x7be940:",['%08x'%h for h in hits])
chk("only 2 callers, both inside the slot targets", hits==[0x7bf112,0x7bf15f],['%08x'%h for h in hits])
print()
print("=== 5. 0x7c37c7 (the [0x780] call) sits in 0x7c3750's tail; 0x7c3750 called from the 0x77c consumers ===")
h2=[0x401000+o for o in range(len(txt)-5) if txt[o] in (0xe8,0xe9) and 0x401000+o+5+struct.unpack('<i',txt[o+1:o+5])[0]==0x7c3750]
print("   callers of 0x7c3750:",['%08x'%h for h in h2])
chk("0x7c3750 called only from 0x7c2f32/0x7c302b (the two 0x77c consumers)", h2==[0x7c2f32,0x7c302b],['%08x'%h for h in h2])
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
