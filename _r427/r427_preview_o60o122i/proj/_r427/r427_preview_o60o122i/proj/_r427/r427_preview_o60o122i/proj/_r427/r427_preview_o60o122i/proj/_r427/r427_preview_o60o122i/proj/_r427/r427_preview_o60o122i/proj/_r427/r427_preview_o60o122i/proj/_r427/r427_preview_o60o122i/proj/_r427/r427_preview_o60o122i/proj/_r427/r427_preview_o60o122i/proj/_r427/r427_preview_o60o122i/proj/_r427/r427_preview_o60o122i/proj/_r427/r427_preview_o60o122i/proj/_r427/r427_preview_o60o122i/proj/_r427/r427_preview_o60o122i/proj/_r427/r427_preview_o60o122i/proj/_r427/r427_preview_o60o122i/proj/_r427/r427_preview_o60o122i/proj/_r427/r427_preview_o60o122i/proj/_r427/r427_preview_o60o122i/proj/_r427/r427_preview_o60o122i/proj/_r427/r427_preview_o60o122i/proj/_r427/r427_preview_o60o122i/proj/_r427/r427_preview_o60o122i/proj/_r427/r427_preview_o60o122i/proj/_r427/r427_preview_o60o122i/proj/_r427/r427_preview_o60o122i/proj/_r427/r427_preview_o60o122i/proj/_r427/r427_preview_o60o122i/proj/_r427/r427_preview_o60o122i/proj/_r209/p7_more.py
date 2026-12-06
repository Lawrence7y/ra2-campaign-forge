# -*- coding: utf-8 -*-
"""(a) 0x526810 尾段返回语义 (b) 0x889f64 全量 mnemonic 统计 + 0x528a10 线性跨度内引用
(c) 0x510d00..0x510d30 找 registrar 真入口 (d) 0x510fb0 末两条 ret 语义 (e) 0x5113f0/0x510e10 参数语义。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1200):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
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
    return ins
def pr(ins,a,b=None,name=''):
    for x in sorted(ins):
        if x>=a and (b is None or x<b):
            i=ins[x]; s=''
            for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
                c=P.cstr(int(tok,16))
                if c: s=' ; "%s"'%c.decode('latin1')
            print('  %04x %-20s %-40s%s'%(x,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('=== (a) 0x526810 tail 0x5268f0..')
pr(rec(0x526810),0x5268f0)
print('=== (c) bytes 0x510cf0..0x510d30 raw')
print('  ',P.RAW[P.r2o(0x510cf0):P.r2o(0x510d30)].hex())
print('  disasm from 0x510d1c:')
for i in list(md.disasm(P.RAW[P.r2o(0x510d1c):P.r2o(0x510d1c)+0x20],0x510d1c)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== (d) 0x510fb0 last block 0x511140..')
pr(rec(0x510fb0),0x511140)
print('=== (e) 0x510e10 head / 0x5113f0 head')
pr(rec(0x5113f0,0x200),0,0x5113f0+0x60)
