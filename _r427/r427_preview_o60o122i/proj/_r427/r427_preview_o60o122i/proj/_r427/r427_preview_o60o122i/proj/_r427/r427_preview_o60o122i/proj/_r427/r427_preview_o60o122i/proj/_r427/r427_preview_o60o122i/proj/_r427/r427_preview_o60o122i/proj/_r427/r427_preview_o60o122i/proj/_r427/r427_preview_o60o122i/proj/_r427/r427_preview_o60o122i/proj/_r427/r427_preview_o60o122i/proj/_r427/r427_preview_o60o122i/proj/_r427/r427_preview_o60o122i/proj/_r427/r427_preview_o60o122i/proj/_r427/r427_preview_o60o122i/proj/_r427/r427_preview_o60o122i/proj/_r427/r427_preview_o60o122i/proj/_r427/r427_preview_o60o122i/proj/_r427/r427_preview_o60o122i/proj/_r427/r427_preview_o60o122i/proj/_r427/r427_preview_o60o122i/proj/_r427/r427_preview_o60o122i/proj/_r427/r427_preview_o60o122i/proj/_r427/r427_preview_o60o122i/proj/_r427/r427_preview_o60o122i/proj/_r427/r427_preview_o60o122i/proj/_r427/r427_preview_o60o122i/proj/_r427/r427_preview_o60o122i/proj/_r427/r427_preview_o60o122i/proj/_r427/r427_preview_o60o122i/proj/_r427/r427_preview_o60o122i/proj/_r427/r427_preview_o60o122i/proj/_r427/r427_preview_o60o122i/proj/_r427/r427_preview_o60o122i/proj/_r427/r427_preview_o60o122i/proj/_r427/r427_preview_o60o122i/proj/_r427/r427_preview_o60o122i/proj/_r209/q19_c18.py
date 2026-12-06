# -*- coding: utf-8 -*-
"""container +0x18 (= House+0x164/0x180/0x19c) 的读写点枚举 + 与容器基址引用共现判定。"""
import sys, re, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; cons=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN)
C18={'0x164':'cont1','0x180':'cont2','0x19c':'cont3'}
fams={'0x14c':'cont1','0x168':'cont2','0x184':'cont3'}
hits={}; fam={}
for a in KS:
    op=LIN[a][2]
    for off,nm in C18.items():
        if ('+ %s]'%off) in op: hits.setdefault(nm,[]).append((a,LIN[a][1],op))
    for off,nm in fams.items():
        if ('+ %s]'%off) in op or ('+ %s,'%off) in op: fam.setdefault(nm,[]).append(a)
out={}
for nm in ('cont1','cont2','cont3'):
    lst=hits.get(nm,[]); f=set(fam.get(nm,[]))
    print('=== %s  +0x18 站点 %d 个（同函数内出现容器基址：%d 处）'%(nm,len(lst),len(f)))
    W=[x for x in lst if x[2].startswith('mov dword ptr') or x[2].startswith('mov byte ptr')]
    R=[x for x in lst if x[1]=='mov' and not x[2].startswith('mov dword ptr') and not x[2].startswith('mov byte ptr')]
    print('  写 %d / 读 %d'%(len(W),len(R)))
    for a,mn,op in lst[:25]: print('   %08x %-6s %s'%(a,mn,op))
    out[nm]={'n':len(lst),'write':len(W),'read':len(R),'sites':[[hex(a),mn,op] for a,mn,op in lst]}
json.dump(out,open(ROOT+'/_r209/q19_c18.json','w'),indent=1)
