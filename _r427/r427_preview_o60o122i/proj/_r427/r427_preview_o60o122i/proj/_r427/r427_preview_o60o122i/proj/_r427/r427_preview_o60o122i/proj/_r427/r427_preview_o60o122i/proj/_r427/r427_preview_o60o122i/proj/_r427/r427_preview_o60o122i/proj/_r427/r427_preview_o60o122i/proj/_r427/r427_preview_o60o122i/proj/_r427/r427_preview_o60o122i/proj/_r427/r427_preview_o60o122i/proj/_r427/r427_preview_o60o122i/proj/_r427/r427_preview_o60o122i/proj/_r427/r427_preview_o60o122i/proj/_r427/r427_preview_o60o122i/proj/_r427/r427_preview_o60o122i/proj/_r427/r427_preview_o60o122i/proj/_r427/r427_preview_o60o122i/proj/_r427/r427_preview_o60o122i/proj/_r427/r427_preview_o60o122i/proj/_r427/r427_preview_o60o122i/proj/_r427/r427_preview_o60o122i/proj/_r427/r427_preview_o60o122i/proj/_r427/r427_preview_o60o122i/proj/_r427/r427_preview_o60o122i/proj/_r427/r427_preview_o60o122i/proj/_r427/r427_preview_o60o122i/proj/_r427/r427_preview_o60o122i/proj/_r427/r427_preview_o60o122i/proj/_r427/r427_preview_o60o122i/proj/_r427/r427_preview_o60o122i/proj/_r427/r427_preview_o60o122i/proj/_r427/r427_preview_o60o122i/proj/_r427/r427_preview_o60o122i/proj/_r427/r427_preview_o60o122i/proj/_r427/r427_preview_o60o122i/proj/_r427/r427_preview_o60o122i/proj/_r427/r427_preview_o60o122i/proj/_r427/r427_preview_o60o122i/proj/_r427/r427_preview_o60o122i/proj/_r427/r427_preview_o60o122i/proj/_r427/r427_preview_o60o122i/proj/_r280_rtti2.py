# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None: return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
p('=== raw dump 0x7e2230..0x7e22d0 ===')
for va in range(0x7e2230,0x7e22d0,4):
    v=dw(va); p('  %s  %08x  %s'%(hex(va),v, (nm(v) or ('COL td='+str(nm(dw(v+0xc))) if nm(dw(v+0xc)) else ''))))
def colsig(c,tag=''):
    p('COL %s%s off(mdisp)=%s td=%s tdname=%s'%(hex(c),tag,dw(c+4),hex(dw(c+0xc)),nm(dw(c+0xc))))
    chd=dw(c+0x10)
    p('   chd',hex(chd) if chd else None)
    if chd is None: return
    p('   chd sig=%s attr=%s numBaseClasses=%s bcds=%s'%(hex(dw(chd)),dw(chd+4),dw(chd+8),hex(dw(chd+0xc))))
    bcds=dw(chd+0xc)
    if not bcds: return
    n=dw(chd+8)
    for i in range(min(n,8)):
        bcd=dw(bcds+4*i)
        if bcd is None: continue
        o=sec_of(bcd)[1]
        t,a,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        p('     bcd%s %s type=%s(%s) mdisp=%d pdisp=%d vdisp=%d'%(i,hex(bcd),hex(t),nm(t),md,pd,vd))
for vt,label in ((0x7e2250,'v1728'),(0x7e2288,'v4'),(0x7e22a4,'main')):
    n=0
    while True:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    p('=== %s vt=%s slots=%d  vt-4=%s (COL?) vt+4n=%s'%(label,hex(vt),n,hex(dw(vt-4)),hex(dw(vt+4*n))))
    colsig(dw(vt-4),' (vt-4)')
    alt=dw(vt+4*n)
    if alt and sec_of(alt)[0] in ('.rdata','.data'):
        colsig(alt,' (after slots)')
open('_r280/rtti2.txt','w').write('\n'.join(P)+'\n')
