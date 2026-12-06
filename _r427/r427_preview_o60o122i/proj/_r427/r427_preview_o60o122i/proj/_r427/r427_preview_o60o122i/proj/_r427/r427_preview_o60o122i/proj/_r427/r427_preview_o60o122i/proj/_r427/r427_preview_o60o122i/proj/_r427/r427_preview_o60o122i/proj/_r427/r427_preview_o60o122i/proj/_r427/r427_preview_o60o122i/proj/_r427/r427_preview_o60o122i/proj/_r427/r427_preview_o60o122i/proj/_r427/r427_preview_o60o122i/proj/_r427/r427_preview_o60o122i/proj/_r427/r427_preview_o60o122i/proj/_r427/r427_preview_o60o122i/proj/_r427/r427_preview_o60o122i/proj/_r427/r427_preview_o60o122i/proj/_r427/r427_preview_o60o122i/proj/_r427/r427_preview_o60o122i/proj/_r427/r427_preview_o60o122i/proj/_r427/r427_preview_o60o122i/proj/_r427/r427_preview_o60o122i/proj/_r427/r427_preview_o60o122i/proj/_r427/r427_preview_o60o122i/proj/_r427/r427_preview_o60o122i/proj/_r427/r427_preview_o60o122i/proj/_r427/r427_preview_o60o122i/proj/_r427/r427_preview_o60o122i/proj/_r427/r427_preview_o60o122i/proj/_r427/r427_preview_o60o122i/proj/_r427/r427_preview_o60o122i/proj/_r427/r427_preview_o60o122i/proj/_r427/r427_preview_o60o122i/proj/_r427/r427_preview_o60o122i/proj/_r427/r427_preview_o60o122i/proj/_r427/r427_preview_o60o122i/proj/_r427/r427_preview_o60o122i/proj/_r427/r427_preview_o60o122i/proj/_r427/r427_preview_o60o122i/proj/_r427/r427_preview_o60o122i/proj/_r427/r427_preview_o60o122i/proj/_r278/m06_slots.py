# -*- coding: utf-8 -*-
"""R278 m06: name the 27 ATC view-0 slots by behaviour + stub reachability controls."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
VTS=[0x7e2000+4*i for i in range(27)]
P('=== A each slot: first instructions and any direct call targets ===')
for i,va in enumerate(VTS):
    v=u32(va)
    ins=txt(v,0x28)
    body=[]
    for a,b,m,o in ins:
        body.append('%s %s %s'%(hex(a),m,o))
    P('slot%02d -> %s : %s'%(i,hex(v),' | '.join(body)))
P('=== B immediates of the two no-op stubs across whole image (raw dword) ===')
for tgt in (0x410580,0x410590,0x4c9150):
    pat=tgt.to_bytes(4,'little'); hits=[]; i=_data.find(pat)
    while i>=0: hits.append(i); i=_data.find(pat,i+1)
    P(hex(tgt),'raw dword occurrences=',len(hits))
P('=== C does .text ever load 0x410580/0x410590 as an immediate? (insn.tsv grep) ===')
import subprocess
for tgt in ('0x410580','0x410590'):
    r=subprocess.run(['rg','-N','\\b%s\\b'%tgt,'_r281_lead/insn.tsv'],capture_output=True,text=True)
    lines=[l for l in r.stdout.strip().split('\n') if l]
    P(tgt,'insn hits=',len(lines))
    for l in lines[:6]: P('   ',l)
P('=== D xrefs of the eight view tables as immediates in .text ===')
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4,0x7e4a28,0x7e4a0c,0x7e4a04,0x7e49fc,0x7e1f50,0x7e1f34):
    r=subprocess.run(['rg','-N','\\b%s\\b'%hex(vt),'_r281_lead/insn.tsv'],capture_output=True,text=True)
    lines=[l for l in r.stdout.strip().split('\n') if l]
    P(hex(vt),'hits=',len(lines),[l.split('\t')[0] for l in lines][:8])
P('=== E QueryInterface result offsets (recheck) ===')
for a in (0x410294,0x4102a9,0x4102be,0x4102d8,0x4102dd,0x4102e0):
    P(hex(a),txt(a,10))
open('/home/t628/projects/ra2-campaign-forge/_r278/m06_slots.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out[:40]))
