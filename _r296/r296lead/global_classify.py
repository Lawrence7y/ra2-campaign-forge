#!/usr/bin/env python3
"""R296 classification of eight global-address operand references in 0x5d7590."""
import sys,re,json
sys.path.insert(0,'_r293')
from lib293 import Corpus,fbody
c=Corpus(); fb=fbody(c,0x5d7590)
G=[0xabfda0,0xabfda4,0xabfda8,0xabfdac,0xabfdad,0xabfdb0,0xabfdb4,0xabfd70]
pat=re.compile(r'\[0x([0-9a-f]+)\]')
hits=[]
for a,bs,mn,op in fb:
    m=pat.search(op)
    if m and int(m.group(1),16) in G: hits.append((a,bs,mn,op,int(m.group(1),16)))
store=[h for h in hits if h[2]=='mov' and re.search(r'\],',h[3])]
rmw=[h for h in hits if h[2]=='inc']
load=[h for h in hits if h[2]=='mov' and re.search(r',\s*dword ptr \[|,\s*byte ptr \[',h[3])]
cmp=[h for h in hits if h[2]=='cmp']
assert len(store)+len(rmw)+len(load)+len(cmp)==len(hits),(len(hits),len(store),len(rmw),len(load),len(cmp))
print('total',len(hits),'store',len(store),'rmw',len(rmw),'load',len(load),'cmp',len(cmp))
print('per_address',{hex(g):sum(1 for h in hits if h[4]==g) for g in G})
json.dump({'total':len(hits),'store':len(store),'rmw':len(rmw),'load':len(load),'cmp':len(cmp),
           'per_address':{hex(g):sum(1 for h in hits if h[4]==g) for g in G}},
          open('_r296/r296lead/global_classify.json','w'),indent=2)
