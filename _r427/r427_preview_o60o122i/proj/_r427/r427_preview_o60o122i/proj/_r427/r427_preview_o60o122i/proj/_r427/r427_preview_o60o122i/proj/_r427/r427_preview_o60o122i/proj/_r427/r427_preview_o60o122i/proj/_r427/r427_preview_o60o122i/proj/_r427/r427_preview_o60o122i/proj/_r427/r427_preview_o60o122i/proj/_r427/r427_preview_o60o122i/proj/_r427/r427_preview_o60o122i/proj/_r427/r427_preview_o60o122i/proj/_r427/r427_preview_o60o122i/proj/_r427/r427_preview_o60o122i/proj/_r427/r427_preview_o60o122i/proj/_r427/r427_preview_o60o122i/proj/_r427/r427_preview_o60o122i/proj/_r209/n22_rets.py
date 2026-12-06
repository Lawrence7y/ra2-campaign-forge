# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def func(entry,cap=0x2000):
    seen=set();work=[entry];ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0];seen.add(a);ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn in('jmp',) and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                t=i.op_str
                if re.match(r'^0x[0-9a-f]+$',t):
                    tt=int(t,16)
                    if entry<=tt<entry+cap: work.append(tt)
            a+=i.size
    return ins
for k,t in (('0x5295f0 bool_read',0x5295f0),('0x5276d0 int_read',0x5276d0),('0x528a10 str_read',0x528a10),
            ('0x475540 house_read',0x475540),('0x529560 bool_write',0x529560),('0x5275c0 int_write',0x5275c0),
            ('0x528660 str_write',0x528660),('0x475610 house_write',0x475610)):
    ins=func(t)
    rts=[(hex(a),ins[a].bytes.hex()) for a in sorted(ins) if ins[a].mnemonic.startswith('ret')]
    print('%-20s ins=%d rets=%s'%(k,len(ins),rts))
