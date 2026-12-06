import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x4000):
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
for t in (0x513100,0x513130,0x512f20,0x512d60,0x512da0,0x5128f0,0x512ae0,0x512b30,0x512b80,0x512e20,0x512a40,0x512a90):
    b=body(t); ks=sorted(b)
    print('0x%-8x n=%-4d span=%-5d rets=%s'%(t,len(b),b[ks[-1]].address+b[ks[-1]].size-ks[0],[(hex(a),b[a].bytes.hex()) for a in ks if b[a].mnemonic.startswith('ret')]))
