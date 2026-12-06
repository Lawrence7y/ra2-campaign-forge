# -*- coding: utf-8 -*-
"""R209-s17 m195（口径终裁）：cmpsd 计数的精确三方对账
 setA = 裸字节 F3A7 地址集；setB = 裸字节 F2A7；setC = skipdata lite 解出的 cmpsd 地址集。
 目标：给出 |setC|、setC 与 setA/setB 的差集，判定 235 与 233 的真实关系（是否 66 前缀 cmpsw 混入）。
"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MDL.skipdata=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
def addrs(pat):
    l=[];j=tb.find(pat)
    while j>=0: l.append(TLO+j); j=tb.find(pat,j+1)
    return set(l)
A=addrs(b'\xf3\xa7'); B=addrs(b'\xf2\xa7')
C={}; cy=set()
a=TLO
while a<THI:
    end=min(a+0x10000,THI); o=r2o(a); o2=r2o(end)
    for addr,size,mn,ops in MDL.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
        if addr<a: continue
        if mn=='cmpsd' or mn.endswith(' cmpsd') or 'cmpsd' in mn: C[addr]=mn
        if 'cmpsw' in mn or 'cmpsb' in mn: cy.add(addr)
    a=end
Cset=set(C)
print('|F3A7|=%d |F2A7|=%d |decoded cmpsd|=%d'%(len(A),len(B),len(Cset)))
print('decoded 减去 (F3A7 ∪ F2A7) = %d  %s'%(len(Cset-(A|B)),[hex(x) for x in sorted(Cset-(A|B))]))
print('(F3A7 ∪ F2A7) 减去 decoded = %d  %s'%(len((A|B)-Cset),[hex(x) for x in sorted((A|B)-Cset)]))
print('被解成 cmpsw/cmpsb 的地址数=%d'%len(cy))
for x in sorted((A|B)-Cset):
    o=r2o(x)
    print('   裸 %08x 前 1 字节=%s  前 3 字节=%s'%(x,RAW[o-1:o].hex(),RAW[o-2:o+2].hex()))
print()
print('结论：F3A7 中真正的 dword 版=%d，其中 66 前缀的 word 版=%d'%(
      len(A)-sum(1 for x in A if x-1>=r2o(TLO) and RAW[r2o(x)-1]==0x66), 
      sum(1 for x in A if RAW[r2o(x)-1]==0x66)))
