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
def anchor(va):
    """return (ins) whose bytes cover va, using anchored decode (back 0..7)"""
    for back in range(0,8):
        s=va-back; t=sec_of(s)
        if not t or t[0]!='.text': continue
        o=va2off(s)
        for ins in md.disasm(data[o:o+16],s):
            if ins.address<=va<ins.address+ins.size: return ins
            break
    return None
def classify(tgt,label):
    tb=struct.pack('<I',tgt); occ=[]; off=0
    while True:
        i=data.find(tb,off)
        if i<0: break
        occ.append(i); off=i+1
    R=[];W=[];IMM=[];FALSE=[]
    for o in occ:
        va=off2va(o); t=sec_of(va) if va else None
        if not t: continue
        if t[0]!='.text': continue
        ins=anchor(va)
        if ins is None: FALSE.append((va,'unanchor')); continue
        got=False
        for i2,op in enumerate(ins.operands):
            if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==tgt:
                w=bool(op.access&capstone.CS_AC_WRITE)
                (W if w else R).append((ins.address,ins.mnemonic,ins.op_str,i2)); got=True
            elif op.type==capstone.x86.X86_OP_IMM and (op.imm & 0xffffffff)==tgt:
                IMM.append((ins.address,ins.mnemonic,ins.op_str)); got=True
        if not got: FALSE.append((va,'%08x %s %s'%(ins.address,ins.mnemonic,ins.op_str)))
    print('### %-18s %08x  RAW=%d  R=%d W=%d IMM=%d FALSE=%d'%(label,tgt,len(occ),len(R),len(W),len(IMM),len(FALSE)))
    for r in R: print('     R   %08x %-7s %-42s op%d'%r)
    for r in W: print('     W   %08x %-7s %-42s op%d'%r)
    for r in IMM: print('     IMM %08x %-7s %-42s'%r)
    for r in FALSE: print('     .   %08x %s'%r)
    return R,W,IMM,FALSE
G=[(0xb0cb78,'slot_map[25]'),(0xb0c1c0,'slot_array'),(0xb0cbdc,'slot_map_end'),(0xb0cb20,'slot_array_end'),
   (0xb0cc1c,'bind_PlanningMode'),(0xb0cd24,'bind_AttackMove'),(0xb0cb3c,'bind_Beacon'),(0xb0cb20,'bind_Deploy'),
   (0xb0c1b8,'bind_Cheer'),(0xb0cb68,'bind_Guard'),(0xb0cb6c,'bind_Stop'),(0xb0cc20,'bind_Team01'),
   (0xb0cc28,'bind_Team02'),(0xb0cd28,'bind_Team03'),(0xb0cb38,'bind_TypeSelect'),(0x8427d0,'cmd_name_table'),
   (0xac4cf4,'notify_flag'),(0xac4b80,'sink_ptr')]
print('=== negative control: 0xb0cb7c / 0xdeadbeef ===')
for tgt in (0xb0cb7c,0xdeadbeef):
    tb=struct.pack('<I',tgt); print('  %08x raw=%d'%(tgt,data.count(tb)))
for t,l in G: classify(t,l)
