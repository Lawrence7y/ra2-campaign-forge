# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x2000):
    seen=set(); work=[entry]; out={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return out
for t in [0x512d30,0x5134d0]:
    ins=body(t); ks=sorted(ins)
    print('### 0x%x n=%d span=[0x%x,0x%x) rets=%s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
    for a in ks:
        i=ins[a]
        if '+ 0x18]' in i.op_str or '0x18]' in i.op_str or 'push' in i.mnemonic or 'call' in i.mnemonic or i.mnemonic.startswith('ret'):
            print('  %08x %-20s %s %s'%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print('=== loader 0x511850: writes to [esp+0x28]/[esp+0x48]/[esp+0x68] and +0x18 stores ===')
L=body(0x511850); ks=sorted(L)
print('loader n=',len(ks),'span',hex(ks[0]),hex(L[ks[-1]].address+L[ks[-1]].size))
for a in ks:
    i=L[a]
    if ('0x18]' in i.op_str and i.mnemonic=='mov' and i.op_str.startswith('dword ptr [e')) or i.op_str in ('dword ptr [esp + 0x28], eax','dword ptr [esp + 0x48], edx'):
        print('  %08x %s %s'%(a,i.mnemonic,i.op_str))
