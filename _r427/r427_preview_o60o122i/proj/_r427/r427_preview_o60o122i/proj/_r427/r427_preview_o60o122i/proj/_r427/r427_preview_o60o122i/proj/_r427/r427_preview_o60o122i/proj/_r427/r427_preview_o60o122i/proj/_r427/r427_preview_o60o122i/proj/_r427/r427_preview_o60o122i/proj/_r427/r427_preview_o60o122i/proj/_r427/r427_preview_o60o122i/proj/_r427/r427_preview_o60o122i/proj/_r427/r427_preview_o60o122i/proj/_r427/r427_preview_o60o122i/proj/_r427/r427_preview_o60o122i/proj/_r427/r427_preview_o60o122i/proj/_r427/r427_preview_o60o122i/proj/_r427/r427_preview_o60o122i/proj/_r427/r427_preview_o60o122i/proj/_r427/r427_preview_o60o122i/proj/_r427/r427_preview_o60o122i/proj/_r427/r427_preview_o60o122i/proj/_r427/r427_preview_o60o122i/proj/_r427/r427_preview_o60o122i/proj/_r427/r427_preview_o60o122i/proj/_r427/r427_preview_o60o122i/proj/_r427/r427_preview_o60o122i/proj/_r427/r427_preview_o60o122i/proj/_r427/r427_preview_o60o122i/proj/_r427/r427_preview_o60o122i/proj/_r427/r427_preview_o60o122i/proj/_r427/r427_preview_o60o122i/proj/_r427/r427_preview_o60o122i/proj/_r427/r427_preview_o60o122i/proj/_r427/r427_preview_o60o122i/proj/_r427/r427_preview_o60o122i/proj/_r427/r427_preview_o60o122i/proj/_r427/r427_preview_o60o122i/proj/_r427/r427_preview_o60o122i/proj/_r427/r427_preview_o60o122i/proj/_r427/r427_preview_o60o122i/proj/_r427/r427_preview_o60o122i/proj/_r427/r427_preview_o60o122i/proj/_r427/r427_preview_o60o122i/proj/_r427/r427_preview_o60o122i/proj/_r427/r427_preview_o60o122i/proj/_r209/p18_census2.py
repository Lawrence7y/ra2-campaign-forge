# -*- coding: utf-8 -*-
"""call 计数口径 v2（订正 v1 的自错：v1 在 k 从小到大遇到第一个 INTERIOR 就返回，
把真命中误判为假命中——判据必须「窗口内任一 k 成立即 BOUNDARY」，且以解码集为准）。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TGT=[0x410a60,0x410b90,0x475540,0x475610,0x510f60,0x510fb0,0x510e10,0x5117d0,0x526b00,0x526810,0x510d10,0x502d30]
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; data=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cand={t:[] for t in TGT}
for i in range(len(data)-5):
    if data[i]==0xE8:
        t=lo+i+5+struct.unpack_from('<i',data,i+1)[0]
        if t in cand: cand[t].append(lo+i)
def cls(c):
    st=set()
    for k in range(1,13):
        a=c-k
        if a<lo: continue
        b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
        if not b: continue
        e=b[0].address+b[0].size
        if e==c: st.add('B')
        elif e>c: st.add('I')
    if 'B' in st: return 'BOUNDARY'
    return 'INTERIOR' if 'I' in st else 'UNKNOWN'
low={t:set() for t in TGT}
cur=lo; end=lo+S['vsize']
while cur<end:
    n=min(0x10000,end-cur)
    for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur):
        if mn=='call':
            for t in TGT:
                if op=='0x%x'%t: low[t].add(a)
    cur+=n
print('%-10s %s'%('target','bytes/decoded/BOUNDARY/INTERIOR/UNKNOWN'))
for t in TGT:
    bs=cand[t]; b_=[];i_=[];u_=[]
    for c in bs:
        v=cls(c)
        (b_ if v=='BOUNDARY' else i_ if v=='INTERIOR' else u_).append(c)
    print('0x%-8x bytes=%2d decoded=%2d BOUNDARY=%2d INTERIOR=%2d UNKNOWN=%2d'%(t,len(bs),len(low[t]),len(b_),len(i_),len(u_)))
    print('    decoded==BOUNDARY? %s ; decoded-only=%s ; interior=%s'%(set(low[t])==set(b_),
          [hex(x) for x in sorted(set(low[t])-set(b_))],[hex(x) for x in i_][:8]))
