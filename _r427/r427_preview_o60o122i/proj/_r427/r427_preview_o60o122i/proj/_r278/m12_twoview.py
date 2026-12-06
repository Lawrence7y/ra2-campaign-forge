# -*- coding: utf-8 -*-
"""R278 m12: AbstractClass ctor family -- six-vptr vs four-vptr writes, CHD mdisp, INotice table xrefs."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,txt
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
P('=== A 0x410120..0x410210 linear ===')
for t in txt(0x410120,0xf0):
    P(hex(t[0]),t[1],t[2],t[3])
P('=== B AbstractClass CHD 0x7fafa8? locate: COL 0x7fb118 -> pCHD ===')
for c in (0x7fb118,0x7fb008,0x7faff0,0x7fafd8):
    P(hex(c),'pTD=',hex(u32(c+0xc)),'pCHD=',hex(u32(c+0x10)),'off=',u32(c+4))
chd=u32(0x7fb118+0x10)
P('CHD=',hex(chd),'sig',u32(chd),'attr',u32(chd+4),'n',u32(chd+8),'pbca',hex(u32(chd+0xc)))
n=u32(chd+8); pb=u32(chd+0xc)
for i in range(n):
    a=u32(pb+4*i)
    P('  idx%d BCD=%s pTD=%s name@'%(i,hex(a),hex(u32(a))),u32(a+4),'mdisp',u32(a+0xc),'attr',u32(a+0x14))
P('=== C INotice tables xrefs as immediates (0x7e1fbc / 0x7e1fb4) ===')
import subprocess
for v in ('0x7e1fbc','0x7e1fb4','0x7e1f50','0x7e1f34'):
    r=subprocess.run(['rg','-N','\\b%s\\b'%v,'/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'],capture_output=True,text=True)
    ls=[l for l in r.stdout.strip().split('\n') if l]
    P(v,'hits=',len(ls))
    for l in ls: P('   ',l.replace('\t',' | '))
open('/home/t628/projects/ra2-campaign-forge/_r278/m12_twoview.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
