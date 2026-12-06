# -*- coding: utf-8 -*-
"""R278 m05: AbstractClass four-view ctor + shared no-op stubs + full slot diff base/derived."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def intext(v): return v is not None and 0x401000<=v<0x7e038d
P('=== A AbstractClass ctor window 0x410180..0x410240 ===')
for t in txt(0x410180,0xc0):
    P(hex(t[0]), t[1], t[2], t[3])
P('=== B all immediates in 0x410100..0x410260 that are abstract vtables ===')
VTS={0x7e1fd4:'ATC view12',0x7e1fdc:'ATC view8',0x7e1fe4:'ATC view4',0x7e2000:'ATC view0',
     0x7e1f24:'AC view12',0x7e1f2c:'AC view8',0x7e1f34:'AC view4?',0x7e1f3c:'AC view0?'}
import re
for va in range(0x410100,0x410260):
    b=rd(va,8)
    if not b: continue
    if b[0]==0xc7:
        for i,v in enumerate(VTS):
            enc=v.to_bytes(4,'little')
            if b.find(enc)>=0:
                P('imm26 @',hex(va),b.hex(),'->',VTS[v],hex(v))
P('=== C AC view tables 4 and 0 candidates ===')
for t in (0x7e1f34,0x7e1f3c,0x7e1f44):
    P(hex(t),'[T-4]=',hex(u32(t-4)) if u32(t-4) is not None else None,
      'slots:',[hex(u32(t+4*i)) for i in range(6) if u32(t+4*i) is not None])
P('=== D 0x4c9150 xrefs (call/lea/jmp immediate) count ===')
import collections
hits=[]
pat=(0x4c9150).to_bytes(4,'little')
i=_data.find(pat)
while i>=0:
    hits.append(i); i=_data.find(pat,i+1)
P('raw occurrences:',len(hits))
P('=== E full slot diff ATC v0 vs CC v0 (27 slots) ===')
diff=[]
for k in range(27):
    a=u32(0x7e2000+4*k); b=u32(0x7e4a28+4*k)
    if a!=b: diff.append((k,hex(a),hex(b)))
P('diff slots:',len(diff))
for d in diff: P('  slot%02d ATC=%s CC=%s'%d)
P('=== F 0x7e1fe4 / 0x7e1fdc / 0x7e1fd4 slot values vs CC ===')
for vt in (0x7e1fe4,0x7e1fdc,0x7e1fd4):
    P(hex(vt),[hex(u32(vt+4*i)) for i in range(6) if u32(vt+4*i) is not None])
P('=== G CC view4/8/12 tables 0x7e4a0c / 0x7e4a04 / 0x7e49fc ===')
for vt in (0x7e4a0c,0x7e4a04,0x7e49fc):
    P(hex(vt),'[T-4]=',hex(u32(vt-4)) if u32(vt-4) is not None else None,
      [hex(u32(vt+4*i)) for i in range(6) if u32(vt+4*i) is not None])
P('=== H does 0x4c9150 appear as slot value anywhere in the 4 ATC + 4 CC tables ===')
for vt,nm in ((0x7e2000,'ATC0'),(0x7e1fe4,'ATC4'),(0x7e1fdc,'ATC8'),(0x7e1fd4,'ATC12'),
              (0x7e4a28,'CC0'),(0x7e4a0c,'CC4'),(0x7e4a04,'CC8'),(0x7e49fc,'CC12')):
    ks=[]
    for i in range(40):
        v=u32(vt+4*i)
        if v==0x4c9150: ks.append(i)
        elif not intext(v): break
    P(nm,hex(vt),'0x4c9150 at slots',ks)
open('/home/t628/projects/ra2-campaign-forge/_r278/m05_abstract.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
