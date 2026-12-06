# -*- coding: utf-8 -*-
import sys, re, struct
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; cons=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN)
print('text lo=0x%x size=%d insns=%d resync=%d'%(TLO,len(TRAW),len(KS),rst))
def body(entry,cap=0x1000):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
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
def calls_of(t):
    s='0x%x'%t
    return [a for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]==s]
for t in [0x512bd0,0x512fa0,0x513370,0x41c8b0,0x5236a0,0x7470d0,0x6a4930,0x6a48a0,0x5116a0]:
    ins=body(t); ks=sorted(ins)
    rets=[(a,ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    imm=[a for a in ks if ins[a].bytes[:1]==b'\xc2']
    print('0x%x body=%d span=[0x%x,0x%x) rets=%s callsites=%d'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),b) for a,b in rets],len(calls_of(t))))
    print('   insns: '+' | '.join('%x:%s %s'%(a,ins[a].mnemonic,ins[a].op_str) for a in ks[:14]))
