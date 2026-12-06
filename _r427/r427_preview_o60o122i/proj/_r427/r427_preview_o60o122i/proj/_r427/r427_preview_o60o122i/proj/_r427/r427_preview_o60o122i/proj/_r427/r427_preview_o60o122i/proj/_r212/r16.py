# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; D=X.B['.data']; T=X.B['.text']
DLO,DHI=D['lo'],D['hi_file']          # 0x812000 .. 0x87e000 (file-backed part)
TLO,THI=T['lo'],T['hi_virt']
print('.data file-backed VA %08x..%08x ; .text %08x..%08x'%(DLO,DHI,TLO,THI))
def intext(v): return TLO<=v<THI
runs=[]; cur=[]; va=DLO
while va+8<=DHI:
    o=X.r2o(va); a,b=struct.unpack_from('<II',R,o)
    if intext(a) and b==0:
        cur.append((va,a)); va+=8
    else:
        if len(cur)>=3: runs.append((cur[0][0],len(cur),cur))
        cur=[]; va+=8
if len(cur)>=3: runs.append((cur[0][0],len(cur),cur))
print('== (ptr_in_text,0) runs >=3 : %d =='%len(runs))
for st,n,c in runs[:12]:
    print(' start=%08x n=%d  %s ... %s'%(st,n,[hex(x[1]) for x in c[:6]],[hex(x[1]) for x in c[-3:]]))
print('== containment ==')
for t in (0x7d3482,0x7d386a,0x7d36ac,0x7d36d5,0x7d3374,0x7d9fac,0x7d9fbd,0x6be0cb,0x6be1c0,0x7dc1aa,0x7cd917,0x7d5f31):
    hit=[(hex(st),n,i) for st,n,c in runs for i,(va2,a) in enumerate(c) if a==t]
    print('  %08x -> %s'%(t,hit))
