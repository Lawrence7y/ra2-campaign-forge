# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1000):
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
# full 0x6832c0 for +0x1180 / +0x11 writes and primary vtable
ins=rec(0x6832c0,0xa00); ks=sorted(ins)
print('0x6832c0 ins=%d span=[0x%x,0x%x)'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size))
prim=[ (a,ins[a].op_str) for a in ks if re.search(r'\[ebp\], 0x7e',ins[a].op_str) ]
print('primary vt installs on [ebp]:',[(hex(a),o) for a,o in prim])
for a in ks:
    if '0x11' in ins[a].op_str and ('180' in ins[a].op_str or '0x11' in ins[a].op_str):
        o=ins[a].op_str
        if re.search(r'\+ 0x11[0-9a-f][0-9a-f]\]',o): print('   0x%x %-26s %s'%(a,ins[a].bytes.hex(),o))
# contexts of +0x1180 dword writers
for site,lo in ((0x5c2dc7,0x5c2d80),(0x5d6977,0x5d6930),(0x5ee761,0x5ee720),(0x68c03d,0x68c000)):
    print('--- ctx %0x'%site)
    b=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x60],lo))
    for i in b: print('    0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
