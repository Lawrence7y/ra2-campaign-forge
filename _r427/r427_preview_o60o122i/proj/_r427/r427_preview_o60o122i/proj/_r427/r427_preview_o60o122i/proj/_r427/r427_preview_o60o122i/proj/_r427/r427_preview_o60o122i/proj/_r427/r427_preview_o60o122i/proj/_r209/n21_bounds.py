# -*- coding: utf-8 -*-
"""用递归可达性（从入口出发沿 jcc/jmp 目标与顺序流）精确求函数体，避免线性走穿到相邻函数。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def func(entry,cap=0x2000):
    seen=set(); work=[entry]; ins={}
    lo,hi=entry,entry
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            lo=min(lo,a); hi=max(hi,a+i.size)
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return lo,hi,ins
TG={'bool_read':0x5295f0,'int_read':0x5276d0,'str_read':0x528a10,'house_read':0x475540,
    'bool_write':0x529560,'int_write':0x5275c0,'str_write':0x528660,'house_write':0x475610,
    'loader':0x6f1090,'writer':0x6f1550,'enc':0x763610,'dec':0x763690}
for k,t in TG.items():
    lo,hi,ins=func(t)
    rts=[(hex(a),ins[a].bytes.hex(),ins[a].op_str) for a in sorted(ins) if ins[a].mnemonic.startswith('ret')]
    print('%-12s 0x%-8x [0x%x,0x%x) ins=%3d rets=%d %s'%(k,t,lo,hi,len(ins),len(rts),rts[:4]))
