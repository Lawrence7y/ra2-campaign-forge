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
RC={}
def retimm(t):
    if t not in RC:
        b=body(t); r={int(b[a].op_str,16) for a in b if b[a].mnemonic.startswith('ret') and b[a].op_str}
        RC[t]=list(r)[0] if len(r)==1 else 0
    return RC[t]
def sim(lo,hi,marks):
    d=0; res={}
    o=P.r2o(lo)
    for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
        if i.address in marks: res[i.address]=d
        mn,op=i.mnemonic,i.op_str
        if mn=='push': d-=4
        elif mn=='pop': d+=4
        elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
        elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
        elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
    return res
M=[0x511e47,0x511e4b,0x511e4f,0x511e5e,0x511e79,0x511e84,0x511e88,0x511e9c,0x511ef1,0x511f18,0x511f1b,0x511f20,0x511f24,0x511f28,0x511f3b]
print('segment 0x511e30..0x511f60 (fall-through):')
r=sim(0x511e30,0x511f60,M)
for k in M: print('  %08x d=%5d'%(k,r.get(k,999)))
# derive temp base from ctor lea: lea ecx,[esp+0x18] at 0x511e4b
print('temp base (from lea at 0x511e4b) =', r.get(0x511e4b,0)+0x18)
for src in (0x511f20,0x511f24,0x511f28):
    print('  src %08x slot=%d'%(src, r.get(src,0)))
