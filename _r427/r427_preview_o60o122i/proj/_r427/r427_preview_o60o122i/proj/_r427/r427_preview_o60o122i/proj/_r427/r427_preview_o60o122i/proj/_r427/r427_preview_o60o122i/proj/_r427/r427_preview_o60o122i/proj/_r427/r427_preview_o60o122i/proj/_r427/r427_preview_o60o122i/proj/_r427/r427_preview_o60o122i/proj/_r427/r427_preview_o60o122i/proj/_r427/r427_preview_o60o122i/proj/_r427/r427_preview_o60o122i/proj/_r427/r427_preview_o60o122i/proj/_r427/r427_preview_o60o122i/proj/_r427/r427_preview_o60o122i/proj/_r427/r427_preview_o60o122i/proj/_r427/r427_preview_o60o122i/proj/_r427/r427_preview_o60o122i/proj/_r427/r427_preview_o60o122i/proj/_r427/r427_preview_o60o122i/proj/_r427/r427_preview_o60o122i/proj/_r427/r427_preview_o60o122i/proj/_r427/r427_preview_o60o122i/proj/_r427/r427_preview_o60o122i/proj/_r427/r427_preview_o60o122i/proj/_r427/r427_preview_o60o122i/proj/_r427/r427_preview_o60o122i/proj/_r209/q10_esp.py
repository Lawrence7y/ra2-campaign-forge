# -*- coding: utf-8 -*-
"""Track esp delta through 0x511850 loader (BFS over basic blocks) and report writes to
temp container +0x18 slots ([esp+0x28],[esp+0x48],[esp+0x68] at delta 0)."""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def ins_at(a):
    o=P.r2o(a)
    if o is None: return None
    b=list(md.disasm(P.RAW[o:o+16],a,count=1))
    return b[0] if b else None
def explore(entry,hi):
    # state: addr -> set(esp delta)
    states={}; work=[(entry,0)]; seen=set()
    while work:
        a,d=work.pop()
        while True:
            if (a,d) in seen: break
            seen.add((a,d))
            i=ins_at(a)
            if i is None or a>=hi: break
            states.setdefault(a,set()).add(d)
            mn,op=i.mnemonic,i.op_str
            if mn.startswith('ret'): break
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp,'): d+=int(op.split(',')[1].strip(),0)
            elif mn=='sub' and op.startswith('esp,'): d-=int(op.split(',')[1].strip(),0)
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',op):
                t=int(op,16)
                if entry<=t<hi: work.append((t,d))
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',op)
                if m:
                    t=int(m.group(1),16)
                    if entry<=t<hi: work.append((t,d))
            a+=i.size
    return states
st=explore(0x511850,0x512165)
print('addrs',len(st))
SLOTS=[0x28,0x48,0x68,0x20,0x24,0x40,0x44,0x64]
for a in sorted(st):
    i=ins_at(a)
    op=i.op_str
    m=re.match(r'^[a-z]+ (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)
    if not m: continue
    off=int(m.group(1),16)
    for d in sorted(st[a]):
        eff=off-d
        if eff in SLOTS and i.mnemonic in ('mov','lea','add','sub','cmp','test','inc','dec','or','and'):
            print('%08x d=%d eff=0x%x %-6s %s'%(a,d,eff,i.mnemonic,op))
