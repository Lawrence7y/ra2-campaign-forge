# -*- coding: utf-8 -*-
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x900):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
ins=rec(0x511850,0x900); ks=sorted(ins)
rets=[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
print('0x511850 ins=%d span=[0x%x,0x%x) rets=%d %s'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,len(rets),rets))
w=[]
for a in ks:
    o=ins[a].op_str; mn=ins[a].mnemonic
    if mn in ('mov','and','or','add','fld','fstp','fst') and re.match(r'^(byte|word|dword|qword) ptr \[esi \+ 0x[0-9a-f]+\], ',o):
        w.append((a,o))
print('writes to [esi+off]: %d'%len(w))
for a,o in w: print('   0x%x %-26s %s'%(a,ins[a].bytes.hex(),o))
calls={}
for a in ks:
    if ins[a].mnemonic=='call':
        calls.setdefault(ins[a].op_str,[]).append(a)
print('calls: %d distinct'%len(calls))
for k,v in sorted(calls.items(),key=lambda x:-len(x[1])): print('   %-12s x%d %s'%(k,len(v),[hex(x) for x in v][:6]))
