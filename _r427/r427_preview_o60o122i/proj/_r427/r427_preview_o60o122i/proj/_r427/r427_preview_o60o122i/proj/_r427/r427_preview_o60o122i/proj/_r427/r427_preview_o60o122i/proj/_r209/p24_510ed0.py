# -*- coding: utf-8 -*-
"""0x510ed0 定体全解 + 21 个调用点分布 + 0x68c030 定体头 + 与 0x510fb0 的关系（互为逆/同为名字→id？）。"""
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
ins=rec(0x510ed0,0x200); ks=sorted(ins)
print('0x510ed0 ins=%d [0x%x,0x%x) rets=%s'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
for a in ks:
    i=ins[a]; s=''
    for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
        c=P.cstr(int(tok,16))
        if c: s=' ; "%s"'%c.decode('latin1')
    print('  %04x %-20s %-40s%s'%(a,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('=== 0x68c030 head 40')
for i in list(md.disasm(P.RAW[P.r2o(0x68c030):P.r2o(0x68c030)+0x50],0x68c030)):
    print('  %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
