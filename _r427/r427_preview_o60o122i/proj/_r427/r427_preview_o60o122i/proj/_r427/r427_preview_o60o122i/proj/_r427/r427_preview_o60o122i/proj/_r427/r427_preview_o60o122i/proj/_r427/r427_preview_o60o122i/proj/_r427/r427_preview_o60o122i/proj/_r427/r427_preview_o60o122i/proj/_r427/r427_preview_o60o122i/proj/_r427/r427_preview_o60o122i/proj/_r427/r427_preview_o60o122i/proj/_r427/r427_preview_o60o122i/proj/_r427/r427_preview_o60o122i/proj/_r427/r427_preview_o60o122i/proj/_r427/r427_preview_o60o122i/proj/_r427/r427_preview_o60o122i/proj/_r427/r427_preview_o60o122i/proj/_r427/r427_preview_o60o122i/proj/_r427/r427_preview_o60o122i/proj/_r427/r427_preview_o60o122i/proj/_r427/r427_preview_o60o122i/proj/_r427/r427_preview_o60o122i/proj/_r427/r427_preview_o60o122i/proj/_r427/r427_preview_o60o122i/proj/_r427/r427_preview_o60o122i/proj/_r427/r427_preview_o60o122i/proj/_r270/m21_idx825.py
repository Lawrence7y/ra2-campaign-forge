# -*- coding: utf-8 -*-
import pefile,struct
from collections import Counter
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32)
print("=== idx 824..828 表项 ===")
for k in range(824,829):
    print("  idx%-4d 0x%08x   next 0x%08x  span=%d B (%d insns cap)"%(k,E[k],E[k+1],E[k+1]-E[k],0))
# disassemble idx825 fully, cap 0x4000 like my usual
def dis(s,e,cap=0x4000):
    o=r2o(s); out=[]
    for i in md.disasm(data[o:o+min(e-s,cap)],s):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
for k in (824,825,826):
    ins=dis(E[k],E[k+1])
    ft=sum(1 for i in ins if i.mnemonic=='call' and i.op_str=='0x7c5f00')
    print("idx%-4d span=%-6d nins=%-4d last=%s ftol=%d"%(k,E[k+1]-E[k],len(ins),ins[-1].mnemonic if ins else '?',ft))
ins=dis(E[825],E[826])
print("=== idx825 first 40 insns ===")
for i in ins[:40]:
    print("   %08x %-8s %s"%(i.address,i.mnemonic,i.op_str))
print("=== ftol positions in idx825 ===")
print([hex(i.address) for i in ins if i.mnemonic=='call' and i.op_str=='0x7c5f00'][:40])
# total ftol across ctor entries with the cap
tot=0; per=[]
for k in range(1,tbln):
    ins=dis(E[k],E[k+1])
    c=sum(1 for i in ins if i.mnemonic=='call' and i.op_str=='0x7c5f00')
    if c: per.append((c,k)); tot+=c
print("total ftol within ctor entries (cap 0x4000)=%d"%tot)
print("top contributors:",sorted(per,reverse=True)[:6])
