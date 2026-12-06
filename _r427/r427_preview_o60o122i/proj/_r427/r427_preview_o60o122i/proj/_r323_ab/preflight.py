#!/usr/bin/env python3
import hashlib, re, struct
from collections import Counter, defaultdict
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'; PE=BASE+'/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
DISPS=(0x13e8,0x13ec); TARGETS=(0x66fe06,0x66fe0c,0x66fe26)
FAKES=(0x66fe07,0x66fe0d,0x66fe27,0x66567c)
def sh(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''):h.update(c)
 return h.hexdigest()
rows=[]; hits=defaultdict(list); phys=0; bad=0
h=hashlib.sha256()
with open(TSV,'rb') as f:
 for raw in f:
  phys+=1; h.update(raw)
  p=raw.decode('utf-8','replace').rstrip('\n').split('\t')
  if len(p)!=4: bad+=1; continue
  a=int(p[0],16); rows.append((a,p[1],p[2],p[3]))
  if a in TARGETS or a in FAKES:
   hits['probe'].append((a,p[1],p[2],p[3]))
  for d in DISPS:
   for pat in ('+' + hex(d)[2:], hex(d)[2:]):
    pass
  for m in re.finditer(r'\[([^\]]+)\]',p[3]):
   e=m.group(1).lower().replace(' ','')
   for d in DISPS:
    if re.search(r'(?<![0-9a-f])'+format(d,'x')+r'(?![0-9a-f])',e):
     hits[d].append((a,p[1],p[2],p[3],e))
print('TSV_SHA',h.hexdigest(),'match',h.hexdigest()==EXP_TSV)
print('PE_SHA',sh(PE),'match',sh(PE)==EXP_PE)
print('ROWS',phys,'PARSE_FAIL',bad,'EXPECT',1392706)
for d in DISPS:
 print('HIT_DISP',hex(d),'count',len(hits[d]))
 bc=Counter()
 for r in hits[d]:
  e=r[4]; base='esi' if re.search(r'(?<![a-z0-9])esi(?![a-z0-9])',e) else ('other' if re.search(r'[a-z]{2,3}',e) else 'none')
  bc[(base,r[2])]+=1
 print(' BY_BASE_MN',sorted((k[0],k[1],v) for k,v in bc.items()))
 print(' SAMPLE',' | '.join('0x%x:%s:%s:%s'%(r[0],r[1],r[2],r[3]) for r in hits[d][:8]))
print('PROBE_ROWS')
for r in hits['probe']: print(' 0x%x\t%s\t%s\t%s'%r)
print('FAKES_FOUND',sorted(set(r[0] for r in hits['probe'] if r[0] in FAKES)))
idx={r[0]:i for i,r in enumerate(rows)}
for t in TARGETS:
 i=idx.get(t)
 if i is None: print('TARGET',hex(t),'ABSENT'); continue
 before=next((rows[j] for j in range(i-1,-1,-1) if rows[j][2].startswith('ret')),None)
 after=next((rows[j] for j in range(i,len(rows)) if rows[j][2].startswith('ret')),None)
 print('BODY',hex(t),'prevret',('0x%x'%before[0]) if before else 'NONE','nextret',('0x%x'%after[0]) if after else 'NONE')
 print(' CTX',' | '.join('0x%x:%s:%s:%s'%rows[j] for j in range(max(0,i-4),min(len(rows),i+5))))
