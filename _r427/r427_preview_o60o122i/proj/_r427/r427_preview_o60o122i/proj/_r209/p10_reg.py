# -*- coding: utf-8 -*-
"""0x510d10 全解 + 0x41001a 目标 + 0x7e14a4 表附近 ±0x40 的指针集合。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== 0x510d10 linear to 0x510e0a (no recursion; ends with ret c3 at 0x510e04 per earlier)')
for i in list(md.disasm(P.RAW[P.r2o(0x510d10):P.r2o(0x510d10)+0x100],0x510d10)):
    s=''
    for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
        c=P.cstr(int(tok,16))
        if c: s=' ; "%s"'%c.decode('latin1')
    print('  %04x %-22s %-34s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('=== 0x41001a')
for i in list(md.disasm(P.RAW[P.r2o(0x41001a):P.r2o(0x41001a)+0x60],0x41001a)):
    s=''
    for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
        c=P.cstr(int(tok,16))
        if c: s=' ; "%s"'%c.decode('latin1')
    print('  %04x %-22s %-34s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('=== table 0x7e1460..0x7e14d0 as dwords')
for v in range(0x7e1460,0x7e14d0,4):
    print('   0x%x = 0x%08x sec=%s'%(v,struct.unpack_from('<I',P.RAW,P.r2o(v))[0],P.sec_of(struct.unpack_from('<I',P.RAW,P.r2o(v))[0])))
