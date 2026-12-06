# -*- coding: utf-8 -*-
"""帧槽绝对化：线性解码 loader，记录每条 esp 相对访问的「帧偏移 = d + off」，
列出帧偏移落在 [-800,-700] 的全部访问（临时容器 1 的 +0x10/+0x14/+0x18 = -748/-744/-740）。"""
import sys, re, json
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
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
ins=[]; i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    ins.append(b[0]); i+=b[0].size
d=0; rows=[]
for x in ins:
    mn,op=x.mnemonic,x.op_str
    for h in (re.match(r'^(?:byte|word|dword) ptr \[esp ([+-]) 0x([0-9a-f]+)\]',op),
              re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp ([+-]) 0x([0-9a-f]+)\]',op),
              re.match(r'^[a-z]{3}, \[esp \+ 0x([0-9a-f]+)\]$',op)):
        if h:
            g=h.groups()
            if len(g)==2: f=int(g[1],16)*(1 if g[0]=='+' else -1)
            else: f=int(g[0],16)
            rows.append((x.address,d+f,mn,op)); break
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
    elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
print('frame accesses in [-800,-700]:')
for a,f,mn,op in rows:
    if -800<=f<=-700: print('  %08x frame=%5d %-6s %s'%(a,f,mn,op))
json.dump([[hex(a),f,mn,op] for a,f,mn,op in rows],open(ROOT+'/_r209/q27.json','w'))
