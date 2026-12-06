# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x400):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
for t in (0x4756f0,):
    ii=rec(t,0x300); ks=sorted(ii)
    print('== 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(t,len(ii),ks[0],ii[ks[-1]].address+ii[ks[-1]].size,[(hex(a),ii[a].bytes.hex()) for a in ks if ii[a].mnemonic.startswith('ret')]))
    for a in ks: print('   0x%x %-26s %-8s %s'%(a,ii[a].bytes.hex(),ii[a].mnemonic,ii[a].op_str))
print('== 0x512096 Side 上下文 ==')
o=P.r2o(0x512080)
for i in md.disasm(P.RAW[o:o+0x50],0x512080): print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
