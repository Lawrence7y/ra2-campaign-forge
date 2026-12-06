# -*- coding: utf-8 -*-
"""0x5257c0 / 0x528660 头部语义（写回器的两个实际落笔函数）+ 0x410b90 恒 1 的结构性理由汇总。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def head(lo,n,name):
    print('=== %s 0x%x (+0x%x)'%(name,lo,n))
    for i in list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+n],lo)):
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-20s %-40s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
head(0x5257c0,0x50,'INT_WRITE_B 0x5257c0')
head(0x528660,0x50,'STR_WRITE 0x528660')
