import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
# 1. function extent of 0x7c7371 family: scan 0x7c7371..0x7c8400, report ret/indirect-jmp
print("=== 0x7c7371 window: rets and indirect jmps ===")
rets=[]
for i in md.disasm(data[f2o(0x7c7371):f2o(0x7c8400)],0x7c7371):
    if i.mnemonic.startswith('ret'): rets.append(i.address)
    if 'dword ptr' in i.op_str and i.mnemonic=='jmp':
        print("  indjmp %08x %-20s %s"%(i.address,i.bytes.hex(),i.op_str))
print("  rets:",[hex(x) for x in rets])
print()
# 2. indirect jump tables in the whole audio cluster 0x7c5000..0x7c8400
print("=== all 'jmp dword ptr [reg*4 + imm]' in 0x7c5000..0x7c8500 ===")
for i in md.disasm(data[f2o(0x7c5000):f2o(0x7c8500)],0x7c5000):
    if i.mnemonic=='jmp' and 'dword ptr' in i.op_str and '*4' in i.op_str:
        print("  %08x %-20s %s"%(i.address,i.bytes.hex(),i.op_str))
print()
# 3. cross-ref context for the two globals
for g in (0x87f90c,0x87f910):
    print("=== 0x%x sites (context) ==="%g)
    i=0
    while i<len(buf)-4:
        if struct.unpack('<I',buf[i:i+4])[0]==g:
            a=TVA+i
            # find instruction containing a-3..a
            for s in range(max(0,a-8),a+1):
                ok=False
                for ins in md.disasm(data[f2o(s):f2o(s)+16],s):
                    if ins.address<=a<ins.address+ins.size:
                        print("   %08x %-16s %s %s"%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); ok=True
                    break
                if ok: break
        i+=1
    print()
