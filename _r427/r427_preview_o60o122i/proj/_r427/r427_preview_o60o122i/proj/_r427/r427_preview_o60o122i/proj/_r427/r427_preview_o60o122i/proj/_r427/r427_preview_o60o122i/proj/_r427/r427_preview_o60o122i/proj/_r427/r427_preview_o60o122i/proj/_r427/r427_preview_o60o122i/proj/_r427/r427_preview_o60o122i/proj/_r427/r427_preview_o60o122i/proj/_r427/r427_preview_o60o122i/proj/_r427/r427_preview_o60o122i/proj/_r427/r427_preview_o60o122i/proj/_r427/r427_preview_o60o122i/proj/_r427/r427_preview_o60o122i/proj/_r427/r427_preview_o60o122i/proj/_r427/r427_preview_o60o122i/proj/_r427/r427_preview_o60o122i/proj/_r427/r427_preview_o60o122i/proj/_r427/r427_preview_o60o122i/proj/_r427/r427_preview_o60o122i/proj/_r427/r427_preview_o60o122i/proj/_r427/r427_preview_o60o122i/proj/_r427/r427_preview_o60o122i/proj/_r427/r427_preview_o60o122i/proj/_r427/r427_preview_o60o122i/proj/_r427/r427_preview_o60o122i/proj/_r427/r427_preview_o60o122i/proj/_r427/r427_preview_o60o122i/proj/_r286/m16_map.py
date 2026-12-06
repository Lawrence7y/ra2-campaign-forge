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
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=data.find(b'\0',o); return data[o:e].decode('latin1')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
names=[struct.unpack('<I',data[va2off(0x8427d0+4*i):va2off(0x8427d0+4*i)+4])[0] for i in range(11)]
print('command name table 0x8427d0 (11 ptrs):')
for i,p in enumerate(names): print('  idx=%2d %08x "%s"'%(i,p,cstr(p)))
print('=== walk init function 0x6cfb90..0x6d0233, extract (str-literal load, global store) pairs ===')
a=0x6cfb90; prev_str=None; out=[]
while a<0x6d0240:
    o=va2off(a); got=False
    for ins in md.disasm(data[o:o+16],a):
        a=ins.address+ins.size; got=True
        # mov esi, imm (str literal candidate)
        if ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[0].type==capstone.x86.X86_OP_REG and ins.reg_name(ins.operands[0].reg)=='esi' and ins.operands[1].type==capstone.x86.X86_OP_IMM:
            v=ins.operands[1].imm; t=sec_of(v)
            if t and t[0] in ('.data','.rdata'):
                s=cstr(v)
                if s and s.isprintable() and len(s)<=32: prev_str=(v,s)
        if ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[0].type==capstone.x86.X86_OP_MEM and ins.operands[0].mem.base==0 and ins.operands[0].mem.index==0:
            disp=ins.operands[0].mem.disp
            if 0xb0c000<=disp<0xb0d400 or 0xac4000<=disp<0xac6000:
                out.append((ins.address,hex(disp),ins.op_str,prev_str))
        break
    if not got: a+=1
for r in out:
    print('  %08x [%s] %-40s after_str=%s'%(r[0],r[1],r[2],r[3]))
