# -*- coding: utf-8 -*-
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1000):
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
ins=rec(0x511850,0x1000); ks=sorted(ins)
print('body ins=%d span=[0x%x,0x%x)'%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size))
# 所有 push 字符串操作数
strs=[]
for a in ks:
    if ins[a].mnemonic in ('push','mov','lea'):
        for m in re.finditer(r'0x8[0-9a-f]{5}',ins[a].op_str):
            v=int(m.group(0),16); s=P.cstr(v,60)
            if s and len(s)>=2 and all(32<=c<127 for c in s):
                strs.append((a,v,s.decode('latin1')))
print('string operands=%d'%len(strs))
for a,v,s in strs: print('   0x%x 0x%x %r'%(a,v,s))
# 每个字符串后的 24 条里出现的 [ebx+off] 写/读 与 call
print('== per-key: 后随 20 条内 [ebx+off] 与 call ==')
for a,v,s in strs:
    post=[x for x in ks if x>a][:20]
    offs=[(hex(x),ins[x].mnemonic,ins[x].op_str) for x in post if re.search(r'\[ebx \+ 0x[0-9a-f]+\]',ins[x].op_str)]
    calls=[(hex(x),ins[x].op_str) for x in post if ins[x].mnemonic=='call'][:3]
    print('   %-22s @0x%x calls=%s offs=%s'%(s,a,calls,[(o[1],o[2]) for o in offs][:3]))
