# -*- coding: utf-8 -*-
"""按指定路径精确模拟 esp（含 ret imm 与 call 参数弹出），把栈写换算成「相对路径起点 esp」
的固定槽号，从而判定临时容器 +0x18 是否被初始化。"""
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
def sim(path):
    """path: list of (lo,hi) address ranges executed in order."""
    d=0; log=[]
    for lo,hi in path:
        o=P.r2o(lo)
        for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
            mn,op=i.mnemonic,i.op_str
            m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\],',op)
            m2=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)
            mr=re.match(r'^[a-z]{3}, \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m or m2 or mr:
                off=int((m or m2 or mr).group(1),16); log.append((i.address,off-d,mn,op))
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
            elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
            elif mn=='call':
                if re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
            elif mn=='and' and op.startswith('esp, '): log.append((i.address,'ALIGN '+op,mn,op))
    return d,log
print('=== path A: 0x511d16..0x511dbe (命中分支) ===')
d,log=sim([(0x511d16,0x511dc0)])
for a,eff,mn,op in log: print('  %08x eff=%-8s %-6s %s'%(a,hex(eff) if isinstance(eff,int) else eff,mn,op))
print('=== path B: 0x511dc0..0x511e20 ===')
d,log=sim([(0x511dc0,0x511e20)])
for a,eff,mn,op in log: print('  %08x eff=%-8s %-6s %s'%(a,hex(eff) if isinstance(eff,int) else eff,mn,op))
