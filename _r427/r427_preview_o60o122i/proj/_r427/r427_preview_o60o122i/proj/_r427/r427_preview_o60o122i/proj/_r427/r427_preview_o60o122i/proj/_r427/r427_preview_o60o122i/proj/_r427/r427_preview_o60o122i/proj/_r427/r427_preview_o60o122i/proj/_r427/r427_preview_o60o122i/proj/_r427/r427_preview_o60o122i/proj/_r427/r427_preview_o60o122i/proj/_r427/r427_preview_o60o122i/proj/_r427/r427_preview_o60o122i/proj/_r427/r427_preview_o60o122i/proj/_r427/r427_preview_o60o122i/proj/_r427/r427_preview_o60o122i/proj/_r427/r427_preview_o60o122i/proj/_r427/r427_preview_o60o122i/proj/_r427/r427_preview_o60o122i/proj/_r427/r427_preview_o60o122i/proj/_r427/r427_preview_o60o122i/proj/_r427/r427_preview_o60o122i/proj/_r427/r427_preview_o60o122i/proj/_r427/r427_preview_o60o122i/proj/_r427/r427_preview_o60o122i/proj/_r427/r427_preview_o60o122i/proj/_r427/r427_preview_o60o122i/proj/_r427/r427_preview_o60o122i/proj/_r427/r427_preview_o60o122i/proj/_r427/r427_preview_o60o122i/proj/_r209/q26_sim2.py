# -*- coding: utf-8 -*-
"""R209 修正版：栈槽号 = d + off（相对入口 esp，向下为负）。追踪临时容器三个字段来源。"""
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
def sim(paths,label):
    d=0; log=[]
    for lo,hi in paths:
        o=P.r2o(lo)
        for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
            mn,op=i.mnemonic,i.op_str
            hits=[re.match(r'^(?:byte|word|dword) ptr \[esp ([+-]) 0x([0-9a-f]+)\]',op),
                  re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp ([+-]) 0x([0-9a-f]+)\]',op)]
            for h in hits:
                if h:
                    off=int(h.group(2),16)*(1 if h.group(1)=='+' else -1)
                    log.append((i.address,d+off,mn,op)); break
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
            elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
            elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
    print('=== %s ==='%label)
    for a,slot,mn,op in log: print('  %08x slot=%5d %-6s %s'%(a,slot,mn,op))
sim([(0x511d16,0x511dc0)],'path A')
sim([(0x511dc0,0x511e20)],'path B')
