# -*- coding: utf-8 -*-
"""5 个未配对 validity 调用点的上下文（判定各自用途）+ 0x510f40 非函数入口的定案。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def ctx(c,before=0x20,after=0x18,label=''):
    print('=== %s @0x%x'%(label,c))
    for i in list(md.disasm(P.RAW[P.r2o(c-before):P.r2o(c-before)+before+after],c-before)):
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            x=P.cstr(int(tok,16))
            if x: s=' ; "%s"'%x.decode('latin1')
        m=' <<' if i.address==c else ''
        print('   %04x %-18s %-36s%s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s,m))
ctx(0x6f10e5,label='loader House')
ctx(0x6f1586,label='writer House')
ctx(0x6f2083,label='?0x6f2083')
ctx(0x6e4610,label='idx at 0x6e4610')
print('=== 0x510f40 inside 0x510ed0? body=[0x510ed0,0x510f52) ->',0x510ed0<=0x510f40<0x510f52)
