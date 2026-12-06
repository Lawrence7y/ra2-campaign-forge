# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
# (a) 全文件搜 Scenario 字符串
raw=P.RAW; hits=[]; i=0
while True:
    j=raw.find(b'Scenario',i)
    if j<0: break
    va=None
    for s in P.SECS:
        if s['rawptr']<=j<s['rawptr']+s['rawsize']: va=s['lo']+(j-s['rawptr']); sec=s['name']; break
    else: va=None; sec='?'
    e=raw.find(b'\0',j,j+120)
    hits.append((va,sec,raw[j:e][:100]))
    i=j+1
print('== Scenario strings: %d =='%len(hits))
for va,sec,s in hits[:40]: print('   0x%x %-8s %r'%(va or 0,sec,s))
# (b) .?AVScenario 名字
print('== .?AVScenario patterns ==', raw.count(b'.?AVScenario'), ' .?AVS =',raw.count(b'.?AVScenarioClass'))
# (c) 0x683610 vtable stores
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
ins=rec(0x683610,0xc00); ks=sorted(ins)
print('== 0x683610 ins=%d span=[0x%x,0x%x) =='%(len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size))
for a in ks:
    o=ins[a].op_str
    if re.search(r', 0x(7e|80|81)[0-9a-f]{4}$',o): print('   0x%x %-26s %s'%(a,ins[a].bytes.hex(),o))
