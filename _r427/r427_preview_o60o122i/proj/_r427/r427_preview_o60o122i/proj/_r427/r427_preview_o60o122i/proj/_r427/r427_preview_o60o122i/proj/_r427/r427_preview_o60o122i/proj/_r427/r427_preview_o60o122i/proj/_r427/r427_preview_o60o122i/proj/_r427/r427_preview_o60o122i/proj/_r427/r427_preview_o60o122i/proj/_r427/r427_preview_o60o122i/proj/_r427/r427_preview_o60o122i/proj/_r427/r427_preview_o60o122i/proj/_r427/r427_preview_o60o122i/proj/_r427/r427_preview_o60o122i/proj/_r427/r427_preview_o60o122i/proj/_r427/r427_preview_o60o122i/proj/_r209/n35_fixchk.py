# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
raw=P.RAW
def func(entry,cap=0x2000):
    seen=set();work=[entry];ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(raw[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0];seen.add(a);ins[a]=i
            if i.mnemonic.startswith('ret'): break
            if i.mnemonic=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if i.mnemonic.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
LB=func(0x6f1090)
MEMD=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
wr=[]
for a in sorted(LB):
    i=LB[a]
    if i.mnemonic!='mov' or ',' not in i.op_str: continue
    d,src=[x.strip() for x in i.op_str.split(',',1)]
    m=MEMD.match(d)
    if m: wr.append((a,int(m.group(2),16),m.group(1),src,i.bytes.hex()))
print('total writes=%d'%len(wr))
reg=[w for w in wr if not re.match(r'^(0x[0-9a-f]+|0)$',w[3])]
imm=[w for w in wr if re.match(r'^(0x[0-9a-f]+|0)$',w[3])]
print('reg=%d imm=%d'%(len(reg),len(imm)))
print('imm writes:',[(hex(w[0]),hex(w[1]),w[3]) for w in imm])
from collections import Counter
c=Counter(w[1] for w in reg)
print('reg distinct off=%d dup=%s'%(len(c),[hex(k) for k,v in c.items() if v>1]))
print('all distinct off=%d'%len({w[1] for w in wr}))
print('c4/c8 writes:',[(hex(w[0]),hex(w[1]),w[3],w[4]) for w in wr if w[1] in (0xc4,0xc8)])
print('c4/c8 all accesses:',[(hex(a),LB[a].mnemonic,LB[a].op_str) for a in sorted(LB) if re.search(r'\[esi \+ 0x(c4|c8)\]',LB[a].op_str)])
W3=func(0x6dd300,cap=0x1000)
print('0x6dd300 ins=%d range=[0x%x,0x%x)'%(len(W3),min(W3),max(W3)+W3[max(W3)].size))
cmpv=sorted({int(m.group(1),16) for a in W3 for m in [re.match(r'^cmp eax, 0x([0-9a-f]+)$',W3[a].mnemonic+' '+W3[a].op_str)] if m})
print('cmp eax vals=%s'%[hex(v) for v in cmpv])
print('push fmt counts: 0x842bdc=%d 0x842bc4=%d'%(sum(1 for a in W3 if W3[a].mnemonic=='push' and W3[a].op_str=='0x842bdc'),sum(1 for a in W3 if W3[a].mnemonic=='push' and W3[a].op_str=='0x842bc4')))
print('push .data cstr in W3:',[(hex(a),P.cstr(int(W3[a].op_str,16))) for a in sorted(W3) if W3[a].mnemonic=='push' and re.match(r'^0x8[0-9a-f]{5}$',W3[a].op_str) and P.cstr(int(W3[a].op_str,16))])
ins510=func(0x510f60)
print('0x510f60 ins=%d range=[0x%x,0x%x)'%(len(ins510),min(ins510),max(ins510)+ins510[max(ins510)].size))
