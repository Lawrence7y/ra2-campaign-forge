# -*- coding: utf-8 -*-
import pefile,struct,math
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def f64(va):
    o=r2o(va); return struct.unpack('<d',data[o:o+8])[0] if o else None
def f32(va):
    o=r2o(va); return struct.unpack('<f',data[o:o+4])[0] if o else None
def has_file(va):
    return r2o(va) is not None
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32)
print("### unit idx 1..13 (0x%08x .. 0x%08x)"%(E[1],E[14]))
for k in range(1,14):
    s=E[k]; e=E[k+1]
    print("--- idx %d  0x%08x .. 0x%08x  (%d B)"%(k,s,e,e-s))
    o=r2o(s)
    for i in md.disasm(data[o:o+min(e-s,0x60)],s):
        print("   %08x  %-8s %s"%(i.address,i.mnemonic,i.op_str))
        if i.mnemonic.startswith('ret'): break
print()
print("### constants referenced in unit (f64 @ .rdata)")
for va in (0x7e1708,0x7e1710,0x7e1718,0x7e1720,0x7e1728,0x7e1730,0x7e1738,0x7e1740,0x7e1748,0x7e1750,0x7e1768,0x7e1770,0x7e1798,0x7e17a0,0x7e8970,0x7e897c):
    print("   0x%08x f64=%-24r f32=%r  file=%s"%(va,f64(va),f32(va),has_file(va)))
print()
print("### unit 28..40 write slots vs unit 1..13 write slots")
def slots(s,e):
    o=r2o(s); w=[]
    for i in md.disasm(data[o:o+min(e-s,0x4000)],s):
        if i.operands and i.operands[0].type==1 and i.operands[0].mem.base==0 and i.operands[0].mem.index==0:
            d=i.operands[0].mem.disp
            if 0x7e1000<=d<0xc00000 and (i.mnemonic.startswith('fst') or i.mnemonic.startswith('fist') or i.mnemonic.startswith('mov')):
                w.append(d)
        if i.mnemonic.startswith('ret'): break
    return w
for base in (1,28,43,61,78):
    tot=[]
    for j in range(13): tot+=slots(E[base+j],E[base+j+1])
    print("  unit@%d: %d slots  %s"%(base,len(tot),' '.join('%08x'%x for x in tot)))
