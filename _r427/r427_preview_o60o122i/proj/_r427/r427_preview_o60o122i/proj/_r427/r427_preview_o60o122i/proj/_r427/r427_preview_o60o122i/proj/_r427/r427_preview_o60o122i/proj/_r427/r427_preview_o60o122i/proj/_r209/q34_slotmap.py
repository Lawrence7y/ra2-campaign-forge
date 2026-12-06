# -*- coding: utf-8 -*-
"""精确槽位映射（含 ret imm 与 call 参数弹出）：对三个容器往返块，
分别给出 (a) 临时对象 this 的 lea 槽号 (b) 赋值 call 站点 (c) 三处回填读源槽号，
并判定「回填 +0x18 的源 == 临时对象 +0x18」。槽号定义为相对函数入口 esp 的帧偏移。"""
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
# path A: 0x511dbe..0x511e20 ; path B: 0x511efe..0x511f60 ; path C: 0x512034..0x512095
PATHS={'cont1(0x14c)':(0x511888,0x511e20),'cont2(0x168)':(0x511ea0,0x511f60),'cont3(0x184)':(0x511fd0,0x512095)}
# Instead of exact path, simulate from function entry following the recorded block starts:
# use linear sim from 0x511850 up to each end, but that ignores branches; use explicit path segments.
SEG={'cont1(0x14c)':[(0x511850,0x5118a0),(0x511cf0,0x511e20)],
     'cont2(0x168)':[(0x511850,0x5118a0),(0x511cf0,0x511dc0),(0x511e30,0x511f60)],
     'cont3(0x184)':[(0x511850,0x5118a0),(0x511cf0,0x511dc0),(0x511e30,0x511ec8),(0x511fd0,0x512095)]}
def sim(segs):
    d=0; log=[]
    for lo,hi in segs:
        o=P.r2o(lo)
        for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
            mn,op=i.mnemonic,i.op_str
            m=re.match(r'^lea ([a-z]{3}), \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m: log.append((i.address,'lea',m.group(1),d+int(m.group(2),16),op))
            m2=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',op)
            m3=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m2: log.append((i.address,'store',None,d+int(m2.group(1),16),op))
            if m3: log.append((i.address,'load',None,d+int(m3.group(1),16),op))
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
            elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
            elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
    return log
for k,segs in SEG.items():
    log=sim(segs)
    print('===',k)
    for a,kind,reg,slot,op in log:
        if kind=='lea' or slot<-100:
            print('   %08x %-5s slot=%5d %-28s %s'%(a,kind,slot,op,reg or ''))
