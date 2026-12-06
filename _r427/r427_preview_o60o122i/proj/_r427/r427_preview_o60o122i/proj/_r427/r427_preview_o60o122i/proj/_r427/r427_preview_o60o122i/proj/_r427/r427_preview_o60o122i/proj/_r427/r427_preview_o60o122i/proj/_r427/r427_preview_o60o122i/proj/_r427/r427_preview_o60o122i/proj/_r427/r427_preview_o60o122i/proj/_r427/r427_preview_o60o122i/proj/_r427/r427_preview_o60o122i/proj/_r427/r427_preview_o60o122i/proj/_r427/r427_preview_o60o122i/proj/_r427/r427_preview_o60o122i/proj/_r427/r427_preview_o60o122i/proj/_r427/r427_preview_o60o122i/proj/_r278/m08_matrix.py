# -*- coding: utf-8 -*-
"""R278 m08: override matrix for the two four-view families + stub census + controls."""
import sys,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
CLASSES_27={'.?AVAbstractTypeClass@@':(0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4),
            '.?AVCampaignClass@@':(0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc)}
# find other 27-pattern classes from atlas file
atl=open('/home/t628/projects/ra2-campaign-forge/_r278/m07_atlas.txt',encoding='utf-8').read().split('\n')
def parse(line):
    cls=line.split()[0]
    vs={}
    for tok in line.split('{')[1:]:
        d=tok.split('}')[0]
        parts=d.split('/')
        off=int(parts[0].split(':')[0].replace('off',''))
        T=int(parts[0].split(':')[1].replace('T',''),16)
        n=int(parts[1].replace('n',''))
        term=int(parts[2].replace('term',''),16) if len(parts)>2 else 0
        vs[off]=(T,n,term)
    return cls,vs
F27={};F24={}
for l in atl:
    if 'views=' not in l or '{' not in l: continue
    cls,vs=parse(l)
    key=tuple(sorted((o,n) for o,(T,n,t) in vs.items()))
    if key==((0,27),(4,6),(8,1),(12,1)): F27[cls]=vs
    if key==((0,24),(4,6),(8,1),(12,1)): F24[cls]=vs
P('=== A family (27,6,1,1) size=',len(F27))
P('=== B family (24,6,1,1) size=',len(F24))
base27=0x7e2000; base24=0x7e1f50
def overrides(vs,base):
    T=vs[0][0]; ov=[]
    for k in range(vs[0][1]):
        a=u32(base+4*k); b=u32(T+4*k)
        if a!=b: ov.append(k)
    return T,ov
P('=== C (27,6,1,1) family: view0 table, slot count, overridden slots vs ATC, stub slots kept ===')
STUB=0x4c9150
stubslots=[k for k in range(27) if u32(base27+4*k)==STUB]
P('ATC view0 stub slots =',stubslots,'(count %d)'%len(stubslots))
for cls in sorted(F27,key=lambda c:F27[c][0][0]):
    T,ov=overrides(F27[cls],base27)
    kept=[k for k in stubslots if u32(T+4*k)==STUB]
    P('  %-40s T=%s n=%d overrides=%d %s | stubs kept=%s'%(cls,hex(T),F27[cls][0][1],len(ov),ov,kept))
P('=== D (24,6,1,1) family ===')
stubslots24=[k for k in range(24) if u32(base24+4*k)==STUB]
P('AbstractClass view0 stub slots =',stubslots24,'(count %d)'%len(stubslots24))
for cls in sorted(F24,key=lambda c:F24[c][0][0]):
    T,ov=overrides(F24[cls],base24)
    kept=[k for k in stubslots24 if u32(T+4*k)==STUB]
    P('  %-40s T=%s overrides=%d %s | stubs kept=%s'%(cls,hex(T),len(ov),ov,kept))
P('=== E view4 tables: are the 6 slots always the same 6 addresses? ===')
for cls,vs in sorted(F27.items()):
    T4=vs[4][0]
    P('  %-40s T4=%s slots=%s'%(cls,hex(T4),[hex(u32(T4+4*i)) for i in range(6)]))
P('=== F view8 / view12 slot values across family ===')
for cls,vs in sorted(F27.items()):
    P('  %-40s T8=%s=%s  T12=%s=%s'%(cls,hex(vs[8][0]),hex(u32(vs[8][0])),hex(vs[12][0]),hex(u32(vs[12][0]))))
P('=== G INoticeSink 0x7e1fbc / INoticeSource 0x7e1fb4 contents ===')
P('0x7e1fbc ->',hex(u32(0x7e1fbc)),txt(u32(0x7e1fbc),8))
P('0x7e1fb4 ->',hex(u32(0x7e1fb4)),txt(u32(0x7e1fb4),8))
P('=== H controls ===')
P('H1 pos: u32(0x7e1ffc)==0x7fb210 ->',hex(u32(0x7e1ffc)))
P('H2 pos: u32(0x7e206c) is a COL (BSurface) ->',hex(u32(0x7e206c)))
P('H3 neg: u32(0x7e2068+4)=0x7e206c value must NOT be .text ->',hex(u32(0x7e206c)), 'in .text?', 0x401000<=u32(0x7e206c)<0x7e038d)
P('H4 neg: slot27 of ATC read as if 28 slots would be a non-.text ->',hex(u32(0x7e2000+4*27)))
P('H5 pos: ATC slot0 = 0x410260 QI ->',hex(u32(0x7e2000)))
P('H6 pos: 0x7e4a28 slot0 = 0x410260 (shared QI) ->',hex(u32(0x7e4a28)))
P('H7 neg: CC view0 terminator is 0 at 0x7e4a94 ->',hex(u32(0x7e4a94)))
P('H8 pos: 0x4c9150 bytes ->', rd(0x4c9150,4).hex())
# raw stub occurrence count check
pat=(0x4c9150).to_bytes(4,'little'); import pefile
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe',fast_load=True)
P('H9: sections',[(s.Name.rstrip(b"\0").decode(),hex(pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress)) for s in pe.sections])
open('/home/t628/projects/ra2-campaign-forge/_r278/m08_matrix.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
