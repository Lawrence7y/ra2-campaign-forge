# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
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
ins=rec(0x683610,0xc00); ks=sorted(ins)
print('== 0x683610 ins=%d span=[0x%x,0x%x) rets=%s'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
for a in ks:
    i=ins[a]
    if i.mnemonic=='mov' and re.search(r', 0x7e[0-9a-f]{4}$',i.op_str): print('   VT 0x%x %-26s %s'%(a,i.bytes.hex(),i.op_str))
# callers of strings
cur=0; refs={}; nins=0; rst=0
TGT={0x826180:'Init Game',0x82615c:'Failed to instantiate Scenario'}
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        for t in TGT:
            if '0x%x'%t in op: refs.setdefault(t,[]).append((a,mn,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d'%(nins,rst))
for t in TGT: print('  str 0x%x %r refs=%s'%(t,TGT[t],[(hex(a),m,o) for a,m,o in refs.get(t,[])]))
print('== 0x48cc90..0x48cd00 ctx ==')
o=P.r2o(0x48cc90)
for i in md.disasm(P.RAW[o:o+0x70],0x48cc90): print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
