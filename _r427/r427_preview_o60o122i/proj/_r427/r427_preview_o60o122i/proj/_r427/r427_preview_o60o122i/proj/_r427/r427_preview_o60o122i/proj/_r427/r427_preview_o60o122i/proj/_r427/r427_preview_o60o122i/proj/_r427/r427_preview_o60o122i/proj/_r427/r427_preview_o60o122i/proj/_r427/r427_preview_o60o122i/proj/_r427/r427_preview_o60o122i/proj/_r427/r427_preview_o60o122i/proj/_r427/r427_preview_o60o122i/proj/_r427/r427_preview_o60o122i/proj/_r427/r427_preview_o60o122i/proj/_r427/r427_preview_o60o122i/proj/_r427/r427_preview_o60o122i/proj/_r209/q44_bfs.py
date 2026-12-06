# -*- coding: utf-8 -*-
"""路径敏感的 esp 数据流（在 loader 0x511850 内 BFS）：找所有写「容器 +0x18 对应栈槽」的指令。
临时对象基址槽（相对入口 esp）由三处 lea 定：cont1 = lea ecx,[esp+0x10]@0x511d9f（d=0）⇒ base=16；
cont2 = lea ecx,[esp+0x18]@0x511e4b（d=8）⇒ base=32；cont3 = lea ecx,[esp+0x18]@0x511fd7（d=8）⇒ base=32。
只要在三个 base 上找 +0x18 的写点。"""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x4000):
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
LO,HI=0x511850,0x512165
L=body(LO,0x4000)
import collections
work=collections.deque([(LO,8)])   # 入口 esp after push ebp/mov/and/sub/push ebx/push esi/push edi unknown; use symbolic? 
# Instead: treat d as relative & require 'and esp,-8' unknown ⇒ use set of deltas; but stores offsets are relative, so
# we only need d relative to entry-esp; 'and esp,0xfffffff8' makes it unknown. Handle by symbol: if 'and esp' seen,
# track d + 'A' ambiguity: we simply explore with a sentinel and skip absolute-slot checks past it. Simpler:
# enumerate all stores and compute slot under the dominant delta -0 (entry) using BFS with delta propagation and
# ignore and-masking by treating pre-mask region separately.
seen=set(); states={}
work=collections.deque([(LO,0)])
while work:
    a,d=work.popleft()
    while True:
        if (a,d) in seen: break
        seen.add((a,d))
        i=L.get(a)
        if i is None: break
        states.setdefault(a,set()).add(d)
        mn,op=i.mnemonic,i.op_str
        if mn.startswith('ret'): break
        if mn=='push': d-=4
        elif mn=='pop': d+=4
        elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
        elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
        elif mn=='and' and op.startswith('esp, '):
            # 对齐：以对齐后的 esp 为锚 d=0（临时对象槽本来就相对该锚）
            d=0
        elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
        if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',op):
            t=int(op,16)
            if LO<=t<HI: work.append((t,d))
            break
        if mn.startswith('j'):
            m=re.match(r'^0x([0-9a-f]+)$',op)
            if m:
                t=int(m.group(1),16)
                if LO<=t<HI: work.append((t,d))
        a+=i.size

print('explored states:',len(seen),'addrs:',len(states))
BASE={'cont1':16,'cont2':32,'cont3':32}
targets={}
for nm,b in BASE.items(): targets[b+0x18]=nm
print('target slots:',{k:v for k,v in targets.items()})
hits=[]
for a in sorted(states):
    i=L[a]
    m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',i.op_str)
    if not m: continue
    off=int(m.group(1),16)
    for d in states[a]:
        if d is None: continue
        slot=d+off
        if slot in targets: hits.append((a,slot,i.mnemonic,i.op_str,targets[slot]))
print('writes to container-+0x18 stack slots:',len(hits))
for h in hits: print('  %08x slot=%d %s %s -> %s'%(h[0],h[1],h[2],h[3],h[4]))
