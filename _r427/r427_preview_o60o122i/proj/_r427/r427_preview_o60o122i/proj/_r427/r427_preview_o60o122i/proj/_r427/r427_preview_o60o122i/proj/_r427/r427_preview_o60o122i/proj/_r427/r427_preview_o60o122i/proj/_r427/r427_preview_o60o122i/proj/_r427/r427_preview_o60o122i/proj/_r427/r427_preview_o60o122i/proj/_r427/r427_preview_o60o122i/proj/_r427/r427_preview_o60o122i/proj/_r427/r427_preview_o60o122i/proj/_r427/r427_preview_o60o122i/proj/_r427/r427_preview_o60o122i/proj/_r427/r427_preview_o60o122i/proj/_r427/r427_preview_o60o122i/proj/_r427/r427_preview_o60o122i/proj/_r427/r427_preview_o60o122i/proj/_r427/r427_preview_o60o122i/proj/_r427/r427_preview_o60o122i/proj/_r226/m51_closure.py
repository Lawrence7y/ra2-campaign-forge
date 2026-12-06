import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def insn_at(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a): return i
    return None
def back_entry(a,lo,step=1):
    x=a
    while x>lo:
        x-=1
        i=insn_at(x)
        if i and i.mnemonic.startswith('ret') and data[f2o(x)+i.size]==0x90:
            nxt=x+i.size
            while data[f2o(nxt)]==0x90: nxt+=1
            return nxt
    return None
print("=== enclosing entries for the two [esi+0x200] writers ===")
for a in (0x75ea39,0x75eca4):
    print("  site %08x -> entry %08x"%(a,back_entry(a,0x75d000)))
    for i in md.disasm(data[f2o(a)-24:f2o(a)+12],a-24):
        print("     %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== chain check: does any site use mov ecx,[reg+0x200] then call [ecx-slot]? (77c/780 users) ===")
for i in md.disasm(data[f2o(0x7c2d00):f2o(0x7c30bf)],0x7c2d00):
    if '[esi + 0x77c]' in (i.op_str or '') or '[esi + 0x780]' in (i.op_str or ''):
        print("   %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 0x759940 head (first 20 insns): does it fetch getter key before call 0x7c2d00? ===")
for i in list(md.disasm(data[f2o(0x759940):f2o(0x759940)+0x50],0x759940))[:20]:
    print("   %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
