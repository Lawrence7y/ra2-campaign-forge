# -*- coding: utf-8 -*-
"""复算审计 A5/A9/A11 三条 FALSE 与 exec T8 分类（主会话亲自复算，§2.12 规则 D）。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def func(entry,cap=0x2000):
    seen=set();work=[entry];ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0];seen.add(a);ins[a]=i
            if i.mnemonic.startswith('ret'): break
            if i.mnemonic=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if i.mnemonic.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
print('=== A11 复算：readers/writers 的 ret 立即数（全 ret，非首 3 条）===')
for t in (0x5276d0,0x5275c0,0x5295f0,0x529560,0x528a10,0x528660,0x475540,0x475610):
    ins=func(t)
    rts=sorted([(a,ins[a].bytes.hex(),ins[a].op_str) for a in ins if ins[a].mnemonic.startswith('ret')])
    vals=set(r[2] for r in rts)
    print('  0x%-7x ins=%3d ret=%s'%(t,len(ins),[('0x%x'%a,b,o) for a,b,o in rts]))
print()
print('=== 0x5275c0 (int 写) 形参使用：ret 0x10 = 4 dword ===')
ins=func(0x5275c0)
for a in sorted(ins):
    i=ins[a]
    if re.search(r'\[esp \+ 0x[0-9a-f]+\]',i.op_str):
        print('  %x %-22s %s'%(a,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print()
print('=== A9 复算：8886f7000000 在两区间的出现次数 ===')
for name,lo,hi in (('LOADER',0x6f1090,0x6f1542),('WRITER',0x6f1550,0x6f1861)):
    blob=P.RAW[P.r2o(lo):P.r2o(hi)]
    print('  %s store8886f7=%d load8a86f7=%d'%(name,blob.count(bytes.fromhex('8886f7000000')),blob.count(bytes.fromhex('8a86f7000000'))))
print()
print('=== T8 分类：按 reader/writer 函数对计数 ===')
D=__import__('json').load(open('_r209/n13_final.json'))
from collections import Counter
c=Counter((r['kind']) for r in D['loader'])
print('  loader kinds',dict(c),'sum',sum(c.values()))
print('  Waypoint/TransportWaypoint 的 reader ret:',hex(P.dw(0)==0 and 0 or 0))
for t in (0x528a10,0x5276d0):
    ins=func(t); rts=[ins[a].op_str for a in sorted(ins) if ins[a].mnemonic.startswith('ret')]
    print('   0x%x rets=%s'%(t,rts))
