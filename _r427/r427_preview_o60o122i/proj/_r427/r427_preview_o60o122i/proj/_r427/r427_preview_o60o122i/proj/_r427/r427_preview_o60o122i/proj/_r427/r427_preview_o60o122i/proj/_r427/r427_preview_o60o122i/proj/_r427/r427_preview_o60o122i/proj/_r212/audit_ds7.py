# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
print('=== C10 对齐链复核：从 site-0x30 线性解码，取 site 前一条 ===')
for a in [0x7c97b2,0x7cb38a,0x7cda1e,0x7d1460,0x7d3180,0x7d5b0e,0x7d5b3d,0x7d5bdf,0x7d7ed4,0x7dabe8]:
    o=X.r2o(a-0x30); seq=list(md.disasm(RAW[o:o+0x34],a-0x30))
    prev=[i for i in seq if i.address+i.size==a]
    hit=[i for i in seq if i.address==a]
    print('  %x prev=%s  site_insn=%s'%(a,(prev[0].mnemonic+' '+prev[0].op_str) if prev else 'NONE',
          (hit[0].mnemonic+' '+hit[0].op_str) if hit else 'NONE'))
print('  push 9 count =',sum(1 for a in [0x7c97b2,0x7cb38a,0x7cda1e,0x7d1460,0x7d3180,0x7d5b0e,0x7d5b3d,0x7d5bdf,0x7d7ed4,0x7dabe8]
      if [i for i in list(md.disasm(RAW[X.r2o(a-0x30):X.r2o(a-0x30)+0x34],a-0x30)) if i.address+i.size==a][0].op_str=='9'))
print('=== C13 0x6bebc0..0x6bec50 与 jmp 0x6bec44 前驱 ===')
o=X.r2o(0x6bebc0)
for i in md.disasm(RAW[o:o+0x90],0x6bebc0): print('   %x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('=== C13 0x7b86b0 段尾 0x7b8700..0x7b8728 ===')
o=X.r2o(0x7b8700)
for i in md.disasm(RAW[o:o+0x28],0x7b8700): print('   %x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('=== C11 抽样：首尾槽与零槽位置 ===')
sl=[struct.unpack_from('<I',RAW,X.r2o(0x812000+i*4))[0] for i in range(3945)]
print('  first5',[hex(x) for x in sl[:5]],'last5',[hex(x) for x in sl[-5:]],'zeros_at',[i for i,x in enumerate(sl) if x==0])
print('  min/max',hex(min(x for x in sl if x)),hex(max(sl)))
