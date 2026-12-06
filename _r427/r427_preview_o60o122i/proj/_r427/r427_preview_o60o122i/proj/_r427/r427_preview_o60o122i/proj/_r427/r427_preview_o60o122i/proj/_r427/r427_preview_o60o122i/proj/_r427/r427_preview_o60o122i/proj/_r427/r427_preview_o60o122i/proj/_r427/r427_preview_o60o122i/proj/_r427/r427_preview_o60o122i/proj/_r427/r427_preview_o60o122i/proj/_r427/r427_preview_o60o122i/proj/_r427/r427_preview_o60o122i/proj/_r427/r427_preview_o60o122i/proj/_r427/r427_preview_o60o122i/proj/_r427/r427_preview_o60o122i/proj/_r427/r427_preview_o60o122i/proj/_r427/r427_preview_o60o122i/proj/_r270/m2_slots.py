import pefile, struct
from capstone import *
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Name.decode().rstrip('\x00')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
    return None
def rd(va,n):
    o=r2o(va); return data[o:o+n] if o is not None else b''
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
tbl_off=r2o(0x812000); n=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%n,data,tbl_off))
def func(end_va, start_va):
    o=r2o(start_va); ln=end_va-start_va; out=[]
    for i in md.disasm(data[o:o+ln], start_va):
        out.append(i)
        if i.mnemonic in ('ret','retn') : break
    return out
print("=== idx47..57 funcs: writes+mems ===")
for k in range(47,58):
    s=E[k]; e=E[k+1]
    ins=func(e,s)
    wr=[]; rdm=[]
    for i in ins:
        if i.mnemonic.startswith('fst') or i.mnemonic in ('mov','movl'):
            if i.operands and i.operands[-1].type==X86_OP_MEM and (i.operands[-1].mem.base==0):
                a=0x400000+i.operands[-1].mem.disp if False else i.operands[-1].mem.disp
                wr.append((hex(i.address), i.mnemonic, hex(a)))
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                a=op.mem.disp
                if not (0x400000<=a<0xc00000): continue
                if i.mnemonic.startswith('fst') or i.mnemonic=='lea': continue
            # collect all disp
    disps=sorted({op.mem.disp for i in ins for op in i.operands if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and 0x400000<=op.mem.disp<0xc00000})
    print("idx%-3d 0x%08x len=%3d  disp=%s"%(k,s,e-s,[hex(x) for x in disps]))
    print("      wr=%s"%[(a,m,hex(d)) for a,m,d in wr])
