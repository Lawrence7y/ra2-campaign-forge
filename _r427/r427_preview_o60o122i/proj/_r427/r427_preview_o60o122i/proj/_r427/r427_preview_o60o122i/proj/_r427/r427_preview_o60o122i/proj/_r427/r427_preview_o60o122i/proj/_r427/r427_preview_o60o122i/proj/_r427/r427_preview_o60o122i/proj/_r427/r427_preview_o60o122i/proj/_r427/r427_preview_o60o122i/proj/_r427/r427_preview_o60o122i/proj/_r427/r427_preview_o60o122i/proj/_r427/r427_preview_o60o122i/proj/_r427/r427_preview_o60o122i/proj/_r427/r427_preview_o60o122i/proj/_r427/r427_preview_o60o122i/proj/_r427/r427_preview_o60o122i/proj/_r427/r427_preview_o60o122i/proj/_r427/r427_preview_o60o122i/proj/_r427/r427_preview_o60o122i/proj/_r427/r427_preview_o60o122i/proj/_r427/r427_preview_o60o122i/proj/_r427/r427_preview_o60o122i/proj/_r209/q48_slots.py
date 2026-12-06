# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
for vt in (0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eabe8,0x7eabc8,0x7eab58,0x7eab3c,0x7eab34,0x7eab2c):
    slots=[P.dw(vt+4*k) or 0 for k in range(8)]
    print('vt 0x%08x slots0..7: %s'%(vt,' '.join('%08x'%s for s in slots)))
print()
def body(entry,cap=0x4000):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32)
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
for t in (0x710af0,0x410320,0x4109c0):
    b=body(t); ks=sorted(b)
    print('0x%x n=%d rets=%s head=%s'%(t,len(b),[(hex(a),b[a].bytes.hex()) for a in ks if b[a].mnemonic.startswith('ret')][:4],
        ' | '.join('%s %s'%(b[a].mnemonic,b[a].op_str) for a in ks[:6])))
