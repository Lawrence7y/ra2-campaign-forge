# -*- coding: utf-8 -*-
"""House 键 0x8173e8 = "Owner"? 及 0x475610 写回侧键集"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for va in (0x8173e8,0x8254ac,0x834828):
    print('0x%x %r'%(va,P.cstr(va,60)))
def rec(entry,cap=0x600):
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
ii=rec(0x475610,0x200); ks=sorted(ii)
print('== 0x475610 ins=%d span=[0x%x,0x%x) =='%(len(ii),ks[0],ii[ks[-1]].address+ii[ks[-1]].size))
for a in ks:
    o=ii[a].op_str
    if ii[a].mnemonic in ('push','call','cmp','mov','lea') and ('0x8' in o or 'call' in ii[a].mnemonic): print('   0x%x %-26s %-8s %s'%(a,ii[a].bytes.hex(),ii[a].mnemonic,o))
