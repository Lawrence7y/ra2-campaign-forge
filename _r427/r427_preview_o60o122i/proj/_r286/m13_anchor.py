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
def true_site(va,tgt):
    """anchored: find back offset so that decode at va-back yields insn with mem disp==tgt covering va"""
    for back in range(0,8):
        s=va-back; t=sec_of(s)
        if not t or t[0]!='.text': continue
        o=va2off(s)
        for ins in md.disasm(data[o:o+16],s):
            if ins.address<=va<ins.address+ins.size:
                for i,op in enumerate(ins.operands):
                    if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==tgt and op.mem.base==0 and op.mem.index==0:
                        w=bool(op.access&capstone.CS_AC_WRITE)
                        return (ins,i,'W' if w else 'R')
            break
    return None
def refs(tgt):
    tb=struct.pack('<I',tgt); occ=[]; off=0
    while True:
        i=data.find(tb,off)
        if i<0: break
        occ.append(i); off=i+1
    out=[];false=0
    for o in occ:
        va=off2va(o)
        if va is None or sec_of(va)[0]!='.text': continue
        r=true_site(va,tgt)
        if r is None: false+=1
        else: out.append((r[0].address,r[0].mnemonic,r[0].op_str,r[2]))
    return out,false
G={0xb0cc1c:'cur_slot_idx',0xb0cb78:'slot_table',0xb0c1c0:'slot_struct_base',0xb0cbdc:'slot_table_end',
   0xb0cb20:'slot_struct_end',0xb0cd24:'key0',0xac4bf4:'cnt_array',0xb0cb3c:'key_cb3c',0xb0cb68:'key_cb68',
   0xb0cb6c:'key_cb6c',0xb0c1b8:'key_c1b8',0xb0cd20:'key_cd20'}
for tgt,name in sorted(G.items()):
    out,false=refs(tgt)
    print('### %-16s %08x true=%d false=%d'%(name,tgt,len(out),false))
    for r in out: print('     %08x %-8s %-40s %s'%r)
print('=== vtable region dump 0x7eb990..0x7eba20 ===')
for va in range(0x7eb990,0x7eba20,4):
    v=struct.unpack('<I',data[va2off(va):va2off(va)+4])[0]
    tag=''
    t=sec_of(v)
    if t and t[0]=='.text': tag='<.text fn>'
    print('  %08x = %08x %s'%(va,v,tag))
