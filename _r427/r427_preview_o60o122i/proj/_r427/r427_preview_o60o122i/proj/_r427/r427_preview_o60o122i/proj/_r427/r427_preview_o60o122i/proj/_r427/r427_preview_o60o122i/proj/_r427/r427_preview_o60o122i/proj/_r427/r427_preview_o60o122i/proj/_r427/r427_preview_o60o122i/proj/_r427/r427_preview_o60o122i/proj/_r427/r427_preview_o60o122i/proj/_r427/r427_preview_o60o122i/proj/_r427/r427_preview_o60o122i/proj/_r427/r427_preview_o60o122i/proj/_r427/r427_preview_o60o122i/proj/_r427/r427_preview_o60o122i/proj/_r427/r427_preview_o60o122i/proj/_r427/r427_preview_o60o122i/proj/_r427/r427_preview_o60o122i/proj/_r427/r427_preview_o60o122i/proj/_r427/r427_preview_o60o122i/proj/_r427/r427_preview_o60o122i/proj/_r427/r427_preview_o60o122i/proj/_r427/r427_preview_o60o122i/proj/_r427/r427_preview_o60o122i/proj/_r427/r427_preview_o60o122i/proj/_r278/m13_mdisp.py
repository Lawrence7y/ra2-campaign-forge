# -*- coding: utf-8 -*-
"""R278 m13: correct BCD field offsets (mdisp at BCD+8) for both CHDs + enclosing funcs of the 6-vptr ctor sites."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def chd(chd,name):
    n=u32(chd+8); pb=u32(chd+0xc)
    P('=== CHD %s %s sig=%d attr=%d n=%d pbca=%s'%(hex(chd),name,u32(chd),u32(chd+4),n,hex(pb)))
    for i in range(n):
        a=u32(pb+4*i)
        P('  idx%d BCD=%-9s pTD=%-9s ncb=%-2d mdisp=%-3d pdisp=%-12d vdisp=%d attr=%d'%(
            i,hex(a),hex(u32(a)),u32(a+4),u32(a+8),u32(a+0xc),u32(a+0x10),u32(a+0x14)))
chd(0x7fb200,'AbstractTypeClass')
chd(0x7fb108,'AbstractClass')
P('=== A enclosing-function scan for the six INotice-writing sites (backward to push ebp/ret) ===')
rows=[]
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[2],p[3]))
BY={a:(m,o) for a,m,o in rows}
ADS=[a for a,m,o in rows]
def enclosing(va):
    i=ADS.index(va) if va in BY else None
    if i is None: return None
    j=i
    while j>0:
        a,m,o=rows[j]
        if m=='ret' or (m=='jmp' and o.startswith('0x')): 
            return rows[j+1][0] if j+1<len(rows) else None
        j-=1
    return rows[0][0]
for va in (0x410174,0x41017b,0x410198,0x4101c0,0x4101d0,0x4101f0,0x5be9bd,0x6cfe3c,0x6e8008,0x6e800f,0x6e803f,0x4105a9,0x4105af):
    P(' site',hex(va),'enclosing=',hex(enclosing(va)) if enclosing(va) else None)
P('=== B function starts: 0x410120 / 0x4101b8 / 0x4101f0 disasm heads ===')
for s in (0x410120,0x410160,0x4101b8,0x4101f0,0x4105a0):
    P(' --',hex(s))
    for t in txt(s,0x50):
        P('   ',hex(t[0]),t[1],t[2],t[3])
        if t[2] in ('ret','jmp') and t[3]=='' : break
open('/home/t628/projects/ra2-campaign-forge/_r278/m13_mdisp.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
