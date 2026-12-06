# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
DLO,DHI=0x412000,0x412000+0x367be4   # .data
TLO,THI=0x401000,0x401000+0x3df38d
def intext(v): return TLO<=v<THI
# 扫描 .data 里 (ptr_in_text, 0) 连续对，长度>=4
o0=X.r2o(DLO); o1=X.r2o(DHI)
runs=[]; cur=[]; va=DLO
while va+8<=DHI:
    o=X.r2o(va); a,b=struct.unpack_from('<II',R,o)
    if intext(a) and b==0: cur.append((va,a)); va+=8
    else:
        if len(cur)>=4: runs.append((cur[0][0],len(cur),cur))
        cur=[]; va+=8
if len(cur)>=4: runs.append((cur[0][0],len(cur),cur))
print('== (ptr,0) runs in .data with >=4 entries: %d =='%len(runs))
for st,n,c in runs[:10]:
    print(' start=%08x n=%d first=%s'%(st,n,[hex(x[1]) for x in c[:8]]))
    print('   last=%s'%[hex(x[1]) for x in c[-4:]])
print('== any run containing our targets ==')
for t in (0x7d3482,0x7d386a,0x7d36ac,0x7d36d5,0x7d3374,0x7d9fac,0x6be0cb,0x7dc1aa,0x7cd917):
    hit=[(st,n,i) for st,n,c in runs for i,(va2,a) in enumerate(c) if a==t]
    print('  %08x in runs: %s'%(t,[(hex(st),n,i) for st,n,i in hit]))
print('== nearest run head line as VA bytes ==')
if runs:
    st,n,c=runs[0]
    print(' %08x..%08x'%(st,st+n*8), R[X.r2o(st):X.r2o(st)+min(n*8,64)].hex())
