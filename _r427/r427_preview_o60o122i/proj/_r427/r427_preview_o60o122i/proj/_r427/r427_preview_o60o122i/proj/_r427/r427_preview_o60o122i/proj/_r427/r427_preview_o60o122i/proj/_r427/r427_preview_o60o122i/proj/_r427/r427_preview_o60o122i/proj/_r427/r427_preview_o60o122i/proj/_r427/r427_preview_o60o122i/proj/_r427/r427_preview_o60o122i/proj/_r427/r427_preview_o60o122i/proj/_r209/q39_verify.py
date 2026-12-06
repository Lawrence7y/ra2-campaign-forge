# -*- coding: utf-8 -*-
import sys, re, json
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
print('=== 0x5236a0 all [esi]/[edi] vfptr installs in address order ===')
b=body(0x5236a0)
for a in sorted(b):
    i=b[a]
    if i.mnemonic=='mov' and re.match(r'^dword ptr \[(esi|edi)( \+ 0x[0-9a-f]+)?\], 0x7',i.op_str):
        print('  %08x %s'%(a,i.op_str))
print('=== 0x41c8b0 / 0x7470d0 same ===')
for t in (0x41c8b0,0x7470d0):
    b=body(t)
    print(' 0x%x:'%t)
    for a in sorted(b):
        i=b[a]
        if i.mnemonic=='mov' and re.match(r'^dword ptr \[(esi|eax)( \+ 0x[0-9a-f]+)?\], 0x7',i.op_str):
            print('   %08x %s'%(a,i.op_str))
print('=== House container +0x18 readers: functions with lea [reg+1xx] AND access [+0x18] ===')
S=[x for x in P.SECS if x['name']=='.text'][0]
import struct
TLO=S['lo']; T=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def find_lea(off):
    pat=re.compile(rb'\x8d[\x40-\xbf].{0,4}',re.S)
    out=[]
    # use disasm_lite linear list instead
    LIN={}; cur=0
    while cur<len(T):
        n=min(0x10000,len(T)-cur)
        cons=0
        for a,sz,mn,op in md.disasm_lite(T[cur:cur+n],TLO+cur):
            cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
        if cons<n: cur+=cons+1 if cons>0 else 1
        else: cur+=n
    for a in LIN:
        mn,op=LIN[a][1],LIN[a][2]
        if mn=='lea' and ('+ 0x%x]'%off) in op: out.append((a,op))
    return out,LIN
for off in (0x14c,0x168,0x184):
    leas,LIN=find_lea(off)
    fns=sorted({a for a,_ in leas})
    print(' lea +0x%x : %d 处 in %d 个地址'%(off,len(leas),len(fns)))
    # check whether any of these functions also read/write +0x18 of the same reg
    hits=0
    for a,op in leas:
        reg=re.search(r'^lea ([a-z]{3}),',op).group(1)
        s=a
        # scan forward within 0x400 bytes for [reg + 0x18]
        for x in range(a,a+0x600,1):
            if x not in LIN: continue
        # simpler: use full-body BFS from nearest function start unknown; use linear window
        for x in sorted(k for k in LIN if a<=k<a+0x600):
            mn2,op2=LIN[x][1],LIN[x][2]
            if ('[%s + 0x18]'%reg) in op2:
                print('    candidate %08x %s %s  (after lea %08x)'%(x,mn2,op2,a)); hits+=1
                break
    print('   window-hits:',hits)
