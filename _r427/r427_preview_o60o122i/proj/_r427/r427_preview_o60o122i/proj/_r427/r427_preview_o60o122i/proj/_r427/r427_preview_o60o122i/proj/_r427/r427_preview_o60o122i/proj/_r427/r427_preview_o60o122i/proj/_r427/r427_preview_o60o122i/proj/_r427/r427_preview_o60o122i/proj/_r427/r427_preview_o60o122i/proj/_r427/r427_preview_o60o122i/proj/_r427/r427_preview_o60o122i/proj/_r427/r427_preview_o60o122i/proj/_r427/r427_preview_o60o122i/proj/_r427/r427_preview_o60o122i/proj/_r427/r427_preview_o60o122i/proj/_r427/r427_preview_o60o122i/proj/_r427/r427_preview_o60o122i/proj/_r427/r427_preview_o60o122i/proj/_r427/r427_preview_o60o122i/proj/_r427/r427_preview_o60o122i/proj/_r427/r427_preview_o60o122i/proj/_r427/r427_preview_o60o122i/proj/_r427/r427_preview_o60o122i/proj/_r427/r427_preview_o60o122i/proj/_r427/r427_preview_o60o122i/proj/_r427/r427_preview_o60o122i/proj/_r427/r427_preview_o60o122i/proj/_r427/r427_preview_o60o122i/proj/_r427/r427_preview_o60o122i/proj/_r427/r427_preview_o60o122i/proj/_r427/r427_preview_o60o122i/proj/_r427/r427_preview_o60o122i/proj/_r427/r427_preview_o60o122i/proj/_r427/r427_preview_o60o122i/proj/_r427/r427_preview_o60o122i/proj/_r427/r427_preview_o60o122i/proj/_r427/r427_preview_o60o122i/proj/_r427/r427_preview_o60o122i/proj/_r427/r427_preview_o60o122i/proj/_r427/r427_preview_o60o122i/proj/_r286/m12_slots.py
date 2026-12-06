import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def off2va(o):
    for t in secs:
        if t[3]<=o<t[3]+t[4]: return t[1]+(o-t[3])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def anchored(va):
    # anchored decode: for back in 0..7, decode at va-back one insn; accept if covers va
    for back in range(0,8):
        s=va-back
        t=sec_of(s)
        if not t or t[0]!='.text': continue
        o=va2off(s)
        for ins in md.disasm(data[o:o+16],s):
            if ins.address<=va<ins.address+ins.size: return ins
            break
    return None
def show(tgt,name):
    tb=struct.pack('<I',tgt); occ=[]; off=0
    while True:
        i=data.find(tb,off)
        if i<0: break
        occ.append(i); off=i+1
    print('### %s = %08x : raw file occurrences %d'%(name,tgt,len(occ)))
    real=[]
    for o in occ:
        va=off2va(o)
        if va is None or sec_of(va)[0]!='.text': 
            print('   off=%06x (non-.text)'%o); continue
        ins=anchored(va)
        if ins is None: print('   va=%08x UNANCHORED'%va); continue
        flag=''
        for i2,op in enumerate(ins.operands):
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==tgt and op.mem.base==0 and op.mem.index==0:
                w=bool(op.access & capstone.CS_AC_WRITE)
                flag='%s%s'%('W' if w else 'R', ' (op%d)'%i2)
        if flag: real.append((ins.address,ins.mnemonic,ins.op_str,flag,ins.bytes.hex()))
        else: print('   va=%08x FALSE-HIT %08x %-7s %s'%(va,ins.address,ins.mnemonic,ins.op_str))
    print('   true sites=%d'%len(real))
    for r in real: print('     %08x %-7s %-40s %s  %s'%r)
    return real
show(0xb0cc1c,'cur_slot_idx')
show(0xb0cb78,'slot_table')
show(0xb0c1c0,'slot_struct_base')
show(0xb0cbdc,'slot_table_end')
show(0xb0cb20,'slot_struct_end')
show(0xb0cd24,'key0')
show(0xac4bf4,'cnt_array')
print('=== vtable owner of 0x7eb9d0/0x7eb9d4 ===')
for colva in (0x7eb9cc,):
    v=struct.unpack('<I',data[va2off(colva):va2off(colva)+4])[0]
    print('  dword@%08x = %08x'%(colva,v))
# find COL with mdisp 0 whose vtable VA==0x7eb9d4 -> COL=0x7eb9d0
o=va2off(0x7eb9d4)
print('  first 6 dwords at 0x7eb9d4:', ' '.join('%08x'%struct.unpack_from('<I',data,o+4*i)[0] for i in range(6)))
o2=va2off(0x7eb9cc)
print('  dword at 0x7eb9cc(=COL?):', '%08x'%struct.unpack_from('<I',data,o2)[0])
print('  dword at 0x7eb9d8/0x7eb9dc:', '%08x %08x'%(struct.unpack_from('<I',data,va2off(0x7eb9d8))[0],struct.unpack_from('<I',data,va2off(0x7eb9dc))[0]))
