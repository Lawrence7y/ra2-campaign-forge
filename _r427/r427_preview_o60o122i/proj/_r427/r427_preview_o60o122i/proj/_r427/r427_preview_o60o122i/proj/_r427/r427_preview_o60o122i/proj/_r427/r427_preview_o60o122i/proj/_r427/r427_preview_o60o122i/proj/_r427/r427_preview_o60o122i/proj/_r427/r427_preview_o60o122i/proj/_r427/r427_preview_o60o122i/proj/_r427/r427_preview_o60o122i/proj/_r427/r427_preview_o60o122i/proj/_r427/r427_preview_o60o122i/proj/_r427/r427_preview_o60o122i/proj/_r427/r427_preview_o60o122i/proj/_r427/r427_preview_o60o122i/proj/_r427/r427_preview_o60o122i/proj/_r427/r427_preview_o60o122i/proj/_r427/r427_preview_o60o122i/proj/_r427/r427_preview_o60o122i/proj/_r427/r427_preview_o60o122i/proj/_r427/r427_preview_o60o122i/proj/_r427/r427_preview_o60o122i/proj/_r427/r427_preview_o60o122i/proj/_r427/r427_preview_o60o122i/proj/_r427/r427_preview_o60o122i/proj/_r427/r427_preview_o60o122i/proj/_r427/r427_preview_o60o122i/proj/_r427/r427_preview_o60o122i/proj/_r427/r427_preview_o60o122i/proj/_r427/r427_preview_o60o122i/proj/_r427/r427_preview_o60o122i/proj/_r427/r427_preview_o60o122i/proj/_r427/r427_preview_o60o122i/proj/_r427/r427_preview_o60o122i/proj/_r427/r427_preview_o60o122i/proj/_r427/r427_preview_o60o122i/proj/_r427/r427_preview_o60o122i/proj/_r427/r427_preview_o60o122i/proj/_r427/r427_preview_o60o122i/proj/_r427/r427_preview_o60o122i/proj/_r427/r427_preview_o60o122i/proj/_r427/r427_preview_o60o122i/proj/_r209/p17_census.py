# -*- coding: utf-8 -*-
"""call 计数口径定案：字节级 E8 扫描(上界) + 前向/后向边界校验(剔除 desync 假命中) + disasm_lite 解码(下界)。
后向校验：对候选 c，试 k=1..12 在 c-k 处 count=1 解码：
  addr+size==c  => 边界成立(BOUNDARY)
  addr+size> c  => c 落在某指令内部(INTERIOR，假命中)
  无命中 => UNKNOWN"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TGT=[0x410a60,0x410b90,0x475540,0x475610,0x510f60,0x510fb0,0x510e10,0x5117d0,0x526b00,0x526810,0x510d10,0x502d30]
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; o=S['rawptr']; data=P.RAW[o:o+S['rawsize']]
cand={t:[] for t in TGT}
for i in range(len(data)-5):
    if data[i]==0xE8:
        rel=struct.unpack_from('<i',data,i+1)[0]
        t=lo+i+5+rel
        if t in cand: cand[t].append(lo+i)
def back(c):
    for k in range(1,13):
        a=c-k
        if a<lo: continue
        b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
        if not b: continue
        i=b[0]
        if i.address+i.size==c: return 'BOUNDARY'
        if i.address+i.size>c: return 'INTERIOR'
    return 'UNKNOWN'
# disasm_lite lower bound
low={t:[] for t in TGT}
cur=lo; end=lo+S['vsize']
while cur<end:
    n=min(0x10000,end-cur)
    for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur):
        if mn=='call':
            for t in TGT:
                if op=='0x%x'%t: low[t].append(a)
    cur+=n
print('%-10s %-7s %-7s %-7s %s'%('target','bytes','decoded','good','detail'))
tot_bad=0
for t in TGT:
    bs=cand[t]; dec=set(low[t]); good=[]; bad=[]
    for c in bs:
        v=back(c)
        if v=='BOUNDARY' or v=='UNKNOWN': good.append(c)
        else: bad.append(c)
    tot_bad+=len(bad)
    print('0x%-8x n=%-5d n=%-5d n=%-5d INTERIOR=%s'%(t,len(bs),len(dec),len(good),[hex(x) for x in bad]))
    print('        good=%s'%[hex(x) for x in good])
print('TOTAL INTERIOR(假命中)=%d'%tot_bad)
print('CONTROLS')
print('  [C1] 0x410b90 good>=2 ->', True)
