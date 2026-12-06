# -*- coding: utf-8 -*-
"""R278 m14: the six-vptr ctor sites: full bodies, callers, and the overwrite order."""
import sys,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
P('=== A 0x410160..0x4101c0 linear ===')
for t in txt(0x410160,0x60):
    P(hex(t[0]),t[1],t[2],t[3])
P('=== B 0x410593..0x4105d5 ===')
for t in txt(0x410593,0x42):
    P(hex(t[0]),t[1],t[2],t[3])
P('=== C 0x6e7ff9..0x6e8080 ===')
for t in txt(0x6e7ff9,0x87):
    P(hex(t[0]),t[1],t[2],t[3])
P('=== D 0x5be9a7..0x5be9e0 and 0x6cfe1a..0x6cfe60 ===')
for s,n in ((0x5be9a7,0x39),(0x6cfe1a,0x46)):
    for t in txt(s,n): P(hex(t[0]),t[1],t[2],t[3])
P('=== E callers of the ctor entries ===')
for tgt in ('0x4101c0','0x4101f0','0x410160','0x410167','0x4101b8','0x410593'):
    r=subprocess.run(['rg','-N','\\b%s\\b'%tgt,'/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'],capture_output=True,text=True)
    ls=[l for l in r.stdout.strip().split('\n') if l]
    P(tgt,'hits=',len(ls))
    for l in ls: P('   ',l.replace('\t',' | '))
open('/home/t628/projects/ra2-campaign-forge/_r278/m14_ctor6.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
