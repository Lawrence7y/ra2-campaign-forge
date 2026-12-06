# -*- coding: utf-8 -*-
"""(f) 0x7e14a4 目标 (g) 0x510d10 registrar 头部与调用点 (h) 0x528a10 线性跨度内 0x889f64 引用
(i) 0x510f40 区域真边界 (j) 0x526b00 / 0x526810 调用点计数。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== (f) 0x7e14a4 region')
print('  sec=',P.sec_of(0x7e14a4),' dwords:')
for v in range(0x7e1490,0x7e14c0,4):
    o=P.r2o(v); print('   0x%x = 0x%08x'%(v,struct.unpack_from('<I',P.RAW,o)[0]))
print('  is IAT? dump imports around:')
import pefile
print('=== (g) 0x510d10 head')
for i in list(md.disasm(P.RAW[P.r2o(0x510d10):P.r2o(0x510d10)+0x30],0x510d10)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== (h) 0x528a10 linear 0x528a10..0x528c10 -> 0x889f64 / 0x8 immediates')
for i in list(md.disasm(P.RAW[P.r2o(0x528a10):P.r2o(0x528a10)+0x1f0],0x528a10)):
    if '0x889f64' in i.op_str or '0x8' in i.op_str:
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('   %04x %-18s %-38s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('=== (i) 0x510f30..0x510f60')
for i in list(md.disasm(P.RAW[P.r2o(0x510f30):P.r2o(0x510f30)+0x36],0x510f30)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
# call counts
TGT=[0x526b00,0x526810,0x510d10,0x510cf0,0x510f40]
TXT=[s for s in P.SECS if s['name']=='.text'][0]
cnt={t:[] for t in TGT}; cur=TXT['lo']; end=TXT['lo']+TXT['vsize']
while cur<end:
    n=min(0x10000,end-cur)
    for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur):
        if mn=='call':
            for t in TGT:
                if op=='0x%x'%t: cnt[t].append(a)
    cur+=n
print('=== call counts')
for t in TGT: print('   call 0x%-7x n=%d %s'%(t,len(cnt[t]),[hex(x) for x in cnt[t][:15]]))
