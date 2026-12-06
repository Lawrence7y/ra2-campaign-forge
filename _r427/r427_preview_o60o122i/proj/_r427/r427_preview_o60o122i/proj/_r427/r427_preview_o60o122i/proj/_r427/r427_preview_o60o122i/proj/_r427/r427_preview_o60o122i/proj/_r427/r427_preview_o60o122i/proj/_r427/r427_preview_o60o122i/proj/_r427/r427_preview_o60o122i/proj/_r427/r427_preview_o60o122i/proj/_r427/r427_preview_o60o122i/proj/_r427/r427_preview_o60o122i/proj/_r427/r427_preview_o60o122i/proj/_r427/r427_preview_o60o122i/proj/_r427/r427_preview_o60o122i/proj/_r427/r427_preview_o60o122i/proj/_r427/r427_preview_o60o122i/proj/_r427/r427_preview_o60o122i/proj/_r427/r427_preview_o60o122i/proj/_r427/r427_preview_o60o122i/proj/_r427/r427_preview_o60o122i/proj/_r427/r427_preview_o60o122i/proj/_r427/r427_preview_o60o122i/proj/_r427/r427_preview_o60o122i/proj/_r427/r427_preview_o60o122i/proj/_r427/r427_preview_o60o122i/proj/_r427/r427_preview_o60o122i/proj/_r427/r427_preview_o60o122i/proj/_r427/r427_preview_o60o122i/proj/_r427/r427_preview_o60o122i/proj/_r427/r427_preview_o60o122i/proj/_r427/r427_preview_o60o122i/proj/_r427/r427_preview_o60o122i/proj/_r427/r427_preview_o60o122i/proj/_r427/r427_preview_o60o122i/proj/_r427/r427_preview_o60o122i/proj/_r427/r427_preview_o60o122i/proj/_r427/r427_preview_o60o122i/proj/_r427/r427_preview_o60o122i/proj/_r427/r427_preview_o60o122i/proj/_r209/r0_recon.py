# -*- coding: utf-8 -*-
import sys,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
print('sha256',hashlib.sha256(P.RAW).hexdigest()[:16])
def rec(entry,cap=0x800):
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
                if m:
                    t=int(m.group(1),16)
                    if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
for t,cap in ((0x5113f0,0x800),(0x5117d0,0x400),(0x528a10,0x600),(0x475540,0x200)):
    ins=rec(t,cap); ks=sorted(ins)
    rets=[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    print('== 0x%x ins=%d span=[0x%x,0x%x) rets=%d %s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,len(rets),rets))
    for a in ks:
        i=ins[a]
        o=i.op_str
        if re.search(r'0x1180|0x11[xab]|0x1b0|esi \+|edi \+|eax, 0x1180',o) or i.mnemonic in('call','push') and '0x' in o:
            print('   0x%x %-22s %-10s %s'%(a,i.bytes.hex(),i.mnemonic,o))
