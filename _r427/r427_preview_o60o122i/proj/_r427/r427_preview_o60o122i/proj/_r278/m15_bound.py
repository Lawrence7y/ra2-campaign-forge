# -*- coding: utf-8 -*-
"""R278 m15: bound proofs for the 27/24-slot view-0 tables + dead-store proof for INotice vptrs."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def colname(c):
    td=u32(c+0xc)
    nm,va0,vs,raw,rawsz=__import__('n_util').sec_of(td+8)
    off=raw+(td+8-va0); e=__import__('n_util')._data.find(b'\0',off)
    return __import__('n_util')._data[off:e].decode()
P('=== A ATC view0 28th dword and what it is ===')
P('u32(0x7e206c)=',hex(u32(0x7e206c)),'COL->',colname(0x7fb260),'off=',u32(0x7fb260+4),'pCHD=',hex(u32(0x7fb260+0x10)))
P('u32(0x7e2070)=',hex(u32(0x7e2070)),' (BSurface view0 slot0)')
P('=== B CC view0 28th dword and next COL ===')
P('u32(0x7e4a94)=',hex(u32(0x7e4a94)))
P('u32(0x7e4a98)=',hex(u32(0x7e4a98) if u32(0x7e4a98) is not None else 0))
c=u32(0x7e4a98)
P('if COL:',hex(c) if c else None, colname(c) if c else None)
P('=== C for all 13 (27,...) classes: n, terminator value, and whether terminator == next COL ===')
CLS=[(0x7e2000,0x7fb210,'AbstractTypeClass'),(0x7e2a50,None,'AITriggerTypeClass'),(0x7e4a28,0x7fc920,'CampaignClass'),
     (0x7eab58,None,'HouseTypeClass'),(0x7f1008,None,'ScriptTypeClass'),(0x7f2ec0,None,'SideClass'),
     (0x7f45c4,None,'TagTypeClass'),(0x7f4680,None,'TaskForceClass'),(0x7f47d0,None,'TeamTypeClass'),
     (0x7f5728,None,'TiberiumClass'),(0x7f5904,None,'TriggerTypeClass'),(0x7f6b30,None,'WarheadTypeClass'),(0x7f73b8,None,'WeaponTypeClass')]
for T,c0,nm in CLS:
    n=0
    while n<400 and intext(u32(T+4*n)): n+=1
    term=u32(T+4*n)
    iscol = (term is not None and term>=0x7f0000 and u32(term+0xc) is not None and u32(term+0x10) is not None)
    P('  %-20s T=%-8s n=%d term@%s=%s isCOL=%s'%(nm,hex(T),n,hex(T+4*n),hex(term) if term is not None else None,iscol))
P('=== D AbstractClass family (24) ===')
CLS2=[(0x7e1f50,'AbstractClass'),(0x7e29a8,'AirstrikeClass'),(0x7e3d10,'BombClass'),(0x7e4b40,'CaptureManagerClass'),
      (0x7e88d0,'FactoryClass'),(0x7f0f78,'ScriptClass'),(0x7f31c8,'SlaveManagerClass'),(0x7f3fe8,'SuperClass'),
      (0x7f44e0,'TagClass'),(0x7f4730,'TeamClass'),(0x7f5180,'TemporalClass'),(0x7f5858,'TriggerClass'),(0x7f59b0,'TubeClass'),(0x7f6e70,'WaypointPathClass')]
for T,nm in CLS2:
    n=0
    while n<400 and intext(u32(T+4*n)): n+=1
    term=u32(T+4*n)
    P('  %-20s T=%-8s n=%d term@%s=%s'%(nm,hex(T),n,hex(T+4*n),hex(term) if term is not None else None))
P('=== E dead-store proof: INotice vtable stores in three ctors are overwritten in same block ===')
for va in (0x410170,0x4101c0,0x6e8000):
    ins=txt(va,0x60)
    P(' -- ctor',hex(va))
    for a,b,m,o in ins:
        P('    ',hex(a),b,m,o)
P('=== F 0x410580 vs 0x4c9150 stub semantics ===')
P('0x410580:',rd(0x410580,4).hex(),' xor al,al; ret 8  -> EAX upper 24 bits NOT cleared')
P('0x4c9150:',rd(0x4c9150,3).hex(),' xor eax,eax; ret   -> full EAX cleared, no stack adjust')
P('INoticeSink own table 0x7e1fbc slot0=',hex(u32(0x7e1fbc)))
P('INoticeSource own table 0x7e1fb4 slot0=',hex(u32(0x7e1fb4)))
open('/home/t628/projects/ra2-campaign-forge/_r278/m15_bound.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
