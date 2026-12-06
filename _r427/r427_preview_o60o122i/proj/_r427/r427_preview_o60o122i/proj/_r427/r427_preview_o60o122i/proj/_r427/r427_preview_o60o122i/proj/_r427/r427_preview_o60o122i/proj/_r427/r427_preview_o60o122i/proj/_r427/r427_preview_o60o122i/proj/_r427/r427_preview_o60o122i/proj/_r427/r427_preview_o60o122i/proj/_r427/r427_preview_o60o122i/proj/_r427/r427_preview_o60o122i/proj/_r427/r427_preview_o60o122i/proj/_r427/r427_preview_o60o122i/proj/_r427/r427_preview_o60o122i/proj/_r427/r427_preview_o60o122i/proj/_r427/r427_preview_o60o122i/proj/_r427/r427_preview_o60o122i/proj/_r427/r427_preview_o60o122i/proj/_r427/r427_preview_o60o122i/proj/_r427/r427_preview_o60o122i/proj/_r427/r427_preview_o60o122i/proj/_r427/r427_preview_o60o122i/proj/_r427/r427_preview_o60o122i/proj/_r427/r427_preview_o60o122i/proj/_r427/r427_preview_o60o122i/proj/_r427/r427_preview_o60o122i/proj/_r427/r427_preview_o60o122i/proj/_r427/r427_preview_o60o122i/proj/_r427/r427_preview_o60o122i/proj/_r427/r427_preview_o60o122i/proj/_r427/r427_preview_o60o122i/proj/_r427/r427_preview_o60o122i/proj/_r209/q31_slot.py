# -*- coding: utf-8 -*-
"""定槽：loader 内所有 esp 相对 store，slot=d+off，列出 slot ∈ {32,36,40,16,48,76}。"""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x3000):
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
# linear decode whole loader, track d, record all esp-relative movs
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
d=0; rows=[]
i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    x=b[0]; i+=x.size
    mn,op=x.mnemonic,x.op_str
    for h in (re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',op),
              re.match(r'^[a-z]+, [a-z]+, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op),
              re.match(r'^[a-z]+, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)):
        if h: rows.append((x.address,d+int(h.group(1),16),mn,op)); break
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
    elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
print('rows total',len(rows))
print('stores/loads at slots of interest:')
for a,slot,mn,op in rows:
    if True:
        kind='STORE' if op.startswith(('byte ptr','word ptr','dword ptr')) else 'load'
        print('  %08x slot=%3d %s %-6s %s'%(a,slot,kind,mn,op))
