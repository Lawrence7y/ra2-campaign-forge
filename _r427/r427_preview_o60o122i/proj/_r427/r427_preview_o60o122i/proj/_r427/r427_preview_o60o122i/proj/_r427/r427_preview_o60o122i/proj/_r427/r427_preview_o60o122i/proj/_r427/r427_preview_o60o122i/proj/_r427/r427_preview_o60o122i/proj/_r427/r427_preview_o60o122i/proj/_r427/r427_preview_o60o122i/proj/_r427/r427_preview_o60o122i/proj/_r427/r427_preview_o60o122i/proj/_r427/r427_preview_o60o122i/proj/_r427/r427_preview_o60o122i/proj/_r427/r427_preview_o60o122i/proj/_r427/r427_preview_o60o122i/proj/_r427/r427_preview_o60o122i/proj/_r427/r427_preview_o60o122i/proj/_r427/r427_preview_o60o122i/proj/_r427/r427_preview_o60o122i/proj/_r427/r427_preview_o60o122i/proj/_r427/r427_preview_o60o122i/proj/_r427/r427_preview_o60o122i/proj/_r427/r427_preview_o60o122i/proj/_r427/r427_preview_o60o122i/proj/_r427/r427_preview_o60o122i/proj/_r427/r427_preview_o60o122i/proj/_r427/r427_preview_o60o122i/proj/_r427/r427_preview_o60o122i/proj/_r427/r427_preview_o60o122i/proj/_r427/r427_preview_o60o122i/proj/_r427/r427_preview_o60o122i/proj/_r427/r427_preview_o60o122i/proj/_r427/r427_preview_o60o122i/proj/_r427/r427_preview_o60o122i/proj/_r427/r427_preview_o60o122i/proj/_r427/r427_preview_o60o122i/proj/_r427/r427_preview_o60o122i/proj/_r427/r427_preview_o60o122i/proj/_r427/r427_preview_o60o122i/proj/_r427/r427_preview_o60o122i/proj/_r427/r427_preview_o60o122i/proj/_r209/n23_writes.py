# -*- coding: utf-8 -*-
"""装载器 0x6f1090 内所有 [esi+off] 为目的操作数的 mov（写站）全表 + 与 33 键 off 集合比对。"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
MEM=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
def body(a,cap=0x1800):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a)); out=[]
    for k,i in enumerate(ins):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            n=ins[k+1] if k+1<len(ins) else None
            if n is None or n.mnemonic in ('nop','int3'): break
    return out
B=body(0x6f1090)
W=[]
for i in B:
    if i.mnemonic!='mov' or ',' not in i.op_str: continue
    d,src=[x.strip() for x in i.op_str.split(',',1)]
    m=MEM.match(d)
    if m: W.append((i.address,int(m.group(2),16),m.group(1),src,i.bytes.hex()))
print('装载器写站总数=%d'%len(W))
for a,off,sz,src,b in W: print('  %x +0x%02x %-5s <- %-14s %s'%(a,off,sz,src,b))
offs=[w[1] for w in W]
print('off 去重=%d 重复=%s'%(len(set(offs)),[o for o in set(offs) if offs.count(o)>1]))
D=json.load(open('_r209/n13_final.json'))
keys={r['key']:r['off'] for r in D['loader']}
kw=set(keys.values()); ws=set(offs)
print('键 off 集合大小=%d  写站 off 集合大小=%d'%(len(kw),len(ws)))
print('写站有而键无:',['+0x%02x'%o for o in sorted(ws-kw)])
print('键有而写站无:',['+0x%02x'%o for o in sorted(kw-ws)])
# 写站中非键写
print('非键写站:')
for a,off,sz,src,b in W:
    if off not in kw: print('   %x +0x%02x <- %s %s'%(a,off,src,b))
