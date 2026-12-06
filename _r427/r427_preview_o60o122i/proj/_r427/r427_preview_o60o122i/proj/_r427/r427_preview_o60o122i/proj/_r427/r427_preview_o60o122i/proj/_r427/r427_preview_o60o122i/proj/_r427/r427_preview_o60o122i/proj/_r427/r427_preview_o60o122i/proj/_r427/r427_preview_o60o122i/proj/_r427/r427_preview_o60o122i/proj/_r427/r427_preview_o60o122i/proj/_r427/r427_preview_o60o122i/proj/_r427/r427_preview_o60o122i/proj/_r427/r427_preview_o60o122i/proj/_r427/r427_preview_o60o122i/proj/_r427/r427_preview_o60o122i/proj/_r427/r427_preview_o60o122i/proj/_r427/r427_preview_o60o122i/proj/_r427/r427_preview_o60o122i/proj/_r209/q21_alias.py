# -*- coding: utf-8 -*-
"""别名感知写点扫描：在 0x511850 loader 内，追踪 lea reg,[esp+N] 定义的栈指针别名，
报告所有经该别名写入的指令，并换算 effective = base+N-(esp delta)。"""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x2000):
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
L=body(0x511850); KS=sorted(L)
RC={}
for a in KS:
    if L[a].mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',L[a].op_str):
        t=int(L[a].op_str,16)
        if t not in RC:
            b=body(t); RC[t]=[int(b[x].op_str,16) for x in sorted(b) if b[x].mnemonic.startswith('ret') and b[x].op_str]
# linear pass with alias map + esp delta; reset alias map at control transfer
d=0; alias={}; events=[]
for a in KS:
    i=L[a]; mn,op=i.mnemonic,i.op_str
    m=re.match(r'^([a-z]{3}), \[esp \+ 0x([0-9a-f]+)\]$',op)
    if mn=='lea' and m: alias[m.group(1)]=(int(m.group(2),16),d)
    if mn=='mov' and re.match(r'^[a-z]{3}, ',op): alias.pop(op.split(',')[0],None)
    if mn in ('push','pop','call') or mn.startswith('j') or mn.startswith('ret'): alias.clear() if mn.startswith('j') or mn.startswith('ret') else None
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
    elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op):
        r=RC.get(int(op,16),[]); d+= r[0] if len(set(r))==1 else 0
    mm=re.match(r'^[a-z]+ (?:byte|word|dword) ptr \[([a-z]{3})\], ',op)
    if mm and mm.group(1) in alias:
        base,dd=alias[mm.group(1)]; eff=base-dd
        events.append((a,eff,mn,op))
print('alias-based stores in loader:',len(events))
for a,eff,mn,op in events:
    if 0x10<=eff<=0x60: print('  %08x eff=0x%02x %s %s'%(a,eff,mn,op))
