# -*- coding: utf-8 -*-
"""两个全局 House 数组：0xa83c9c/0xa83ca8（名字表，元素 +0x24/+0x64/+0xb8）与
0xa8022c/0xa80238（索引表）。求 0xa8022c 附近的真实函数头 + 两表引用点统计 + 0x889f64 的段内偏移（零填充证明）。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== .data 尾部零填充证明')
s=[x for x in P.SECS if x['name']=='.data'][0]
print('  .data lo=0x%x rawsz=0x%x vsz=0x%x => raw ends 0x%x, virt ends 0x%x'%(s['lo'],s['rawsize'],s['vsize'],s['hi_file'],s['hi_virt']))
for v in (0x889f64,0xa83c9c,0xa83ca8,0xa8022c,0xa80238):
    print('   0x%-8x off_in_data=0x%-7x beyond_raw=%s sec=%s'%(v,v-s['lo'],v>=s['hi_file'],P.sec_of(v)))
print('=== 0x510eec..0x510f52 aligned disasm')
for i in list(md.disasm(P.RAW[P.r2o(0x510ee0):P.r2o(0x510ee0)+0x78],0x510ee0)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== refs census for 0xa8022c / 0xa80238 / 0xa83c9c / 0xa83ca8 (disasm_lite)')
TARG=[0xa8022c,0xa80238,0xa83c9c,0xa83ca8]
S=[x for x in P.SECS if x['name']=='.text'][0]
hits={t:[] for t in TARG}
cur=S['lo']; end=S['lo']+S['vsize']
while cur<end:
    n=min(0x10000,end-cur)
    for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur):
        for t in TARG:
            if '0x%x'%t in op: hits[t].append((a,mn,op))
    cur+=n
for t in TARG:
    print('  0x%-8x n=%d'%(t,len(hits[t])))
    for a,mn,op in hits[t][:6]: print('     %04x %-8s %s'%(a,mn,op))
