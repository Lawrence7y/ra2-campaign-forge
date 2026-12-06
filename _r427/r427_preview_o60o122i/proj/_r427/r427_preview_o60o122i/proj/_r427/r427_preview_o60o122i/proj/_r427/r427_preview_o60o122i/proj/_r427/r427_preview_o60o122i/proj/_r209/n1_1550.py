# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
A=0x6f1550
blob=P.RAW[P.r2o(A):P.r2o(A)+0x1400]
ins=list(md.disasm(blob,A))
# extent: stop after ret followed by nop padding
body=[]
for k,i in enumerate(ins):
    body.append(i)
    if i.mnemonic.startswith('ret'):
        nxt=ins[k+1] if k+1<len(ins) else None
        if nxt is None or nxt.mnemonic=='nop': break
print('body ins=%d range=[0x%x,0x%x)'%(len(body),body[0].address,body[-1].address+body[-1].size))
# classify
wr=[];rd={}
esire=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
for i in body:
    m=esire.match(i.op_str)
    if m:
        off=int(m.group(2),16)
        # write if dest operand
        dst=i.op_str.split(',')[0].strip()
        if dst==i.op_str:
            wr.append((i.address,off,i.mnemonic,i.bytes.hex(),i.op_str))
        else:
            rd.setdefault(off,[]).append((i.address,i.mnemonic,i.bytes.hex()))
print('--- writes to [esi+off] :',len(wr))
for w in wr: print('  %x +0x%x %s %s  %s'%w)
print('--- read offsets:',len(rd))
for off in sorted(rd): print('  +0x%x x%d  %s'%(off,len(rd[off]),[hex(a) for a,_,_ in rd[off]]))
# immediate strings pushed
print('--- imm pushes in .data (keys) ---')
seen=[]
for i in body:
    for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
        v=int(tok,16)
        if P.where(v) in ('.data','.rdata'):
            s=P.cstr(v)
            seen.append((i.address,v,s))
            print('  %x -> 0x%x %r'%(i.address,v,s))
print('--- call targets histogram ---')
from collections import Counter
c=Counter()
for i in body:
    if i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        c[i.op_str]+=1
for k,v in c.most_common(20): print('  %s x%d'%(k,v))
