# -*- coding: utf-8 -*-
import sys, re, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x1000):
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
def mask(op,keep_reg=False):
    s=op
    s=re.sub(r'0x[0-9a-f]+','*',s)
    if not keep_reg:
        s=re.sub(r'\b(e[a-d]x|e[sd]i|e[bp]x|e[sd]p|[abcd][lh]|[sd]il|[sd]ih)\b','R',s)
    # jump targets already masked
    return s
def norm(entry,keep_reg=False,drop_jmp=False):
    ins=body(entry); ks=sorted(ins)
    out=[]
    for a in ks:
        i=ins[a]
        if drop_jmp and (i.mnemonic.startswith('j') or i.mnemonic=='call'): continue
        out.append((i.mnemonic,mask(i.op_str,keep_reg)))
    return out
A=norm(0x512bd0); B=norm(0x512fa0); C=norm(0x513370)
print('lens',len(A),len(B),len(C))
for nm,x in (('B',B),('C',C)):
    diffs=[(i,A[i],x[i]) for i in range(min(len(A),len(x))) if A[i]!=x[i]]
    print(nm,'diffs',len(diffs),diffs[:6])
print('sha1 masked', hashlib.sha1(repr(A).encode()).hexdigest()[:16])
print('first 10 masked:', A[:10])
# raw byte-level compare of normalized bodies? compare masked with regs kept
A2=norm(0x512bd0,keep_reg=True)
print('reg-kept sha1',hashlib.sha1(repr(A2).encode()).hexdigest()[:16], 'vs B', hashlib.sha1(repr(norm(0x512fa0,True)).encode()).hexdigest()[:16],'vs C',hashlib.sha1(repr(norm(0x513370,True)).encode()).hexdigest()[:16])
# control: compare with ctor 0x512dc0
D=norm(0x512dc0); print('ctor0x512dc0 len',len(D),'diffs vs A',sum(1 for i in range(min(len(A),len(D))) if A[i]!=D[i]))
E=norm(0x512fa0,drop_jmp=True); F=norm(0x512bd0,drop_jmp=True)
print('mnemonic-only compare A vs B:', sum(1 for i in range(min(len(E),len(F))) if E[i][0]!=F[i][0]))
# absolute-address signature (real addresses) for the 3
for t in (0x512bd0,0x512fa0,0x513370):
    ins=body(t); ks=sorted(ins)
    print('0x%x abs rets %s'%(t,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
