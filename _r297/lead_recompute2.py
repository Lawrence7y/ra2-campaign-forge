#!/usr/bin/env python3
# R297 rule-D second pass: direct callers into installer ranges, body identity, file hygiene.
import hashlib,struct,bisect
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge'); TSV=ROOT/'_r281_lead/insn.tsv'
def sha_file(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''): h.update(b)
 return h.hexdigest()
# installer ranges from card A
ranges=[(0x49eccb,0x49ed2a,0x49eceb,0x7e5c04),(0x49ee06,0x49ee56,0x49ee16,0x7e5c24),(0x49ef9b,0x49efe6,0x49efa6,0x7e5c24),(0x49efe9,0x49f036,0x49eff6,0x7e5c04)]
rows=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  p=line.rstrip('\n').split('\t')
  if len(p)>=4:
   try: rows.append((int(p[0],16),p[1],p[2],p[3]))
   except: pass
by={r[0]:r for r in rows}; adds=sorted(by)
print('DIRECT_CALLERS')
for lo,hi,store,vt in ranges:
 found=[]
 for r in rows:
  if r[2]!='call': continue
  op=r[3].lower()
  # resolve direct call operand: e8 rel32 -> target computed from instruction end; TSV operand is symbolic target typically
  # card A matched target address text; do both text match and rel32 decode below
  if any(f'0x{x:x}' in op for x in range(lo,hi+1)): found.append((hex(r[0]),r[1],r[2],r[3]))
 print(hex(store),'range',hex(lo),hex(hi),'text_matches',len(found),found[:5])
# decode e8 rel32 from PE mapping
img=(ROOT/'ra2bench/gamemd.exe').read_bytes(); e=struct.unpack_from('<I',img,0x3c)[0]; ns=struct.unpack_from('<H',img,e+6)[0]; osz=struct.unpack_from('<H',img,e+20)[0]; ib=struct.unpack_from('<I',img,e+24+28)[0]
secs=[]
for i in range(ns):
 o=e+24+osz+40*i; nm=img[o:o+8].rstrip(b'\0').decode('ascii','replace'); vs,va,rs,ro=struct.unpack_from('<IIII',img,o+8); secs.append((nm,ib+va,vs,ro,rs))
def rd(va,n):
 for nm,s,v,ro,rs in secs:
  if s<=va<s+v:
   o=ro+(va-s)
   if o+n<=min(len(img),ro+rs): return img[o:o+n]
 return b''
print('E8_REL32_CALLERS')
for lo,hi,store,vt in ranges:
 found=[]
 for a,raw,m,op in rows:
  if m!='call': continue
  # operand may be absolute target text; rely on raw encoding e8 with rel32
  try: b=bytes.fromhex(raw)
  except: continue
  if len(b)==5 and b[0]==0xe8:
   rel=struct.unpack('<i',b[1:])[0]; tgt=(a+5+rel)&0xffffffff
   if lo<=tgt<=hi: found.append((hex(a),raw,hex(tgt)))
 print(hex(store),'callers',len(found),found)
# body byte identity up to first ret via PE bytes
print('BODY_HEX_IDENTITY')
for a,b in [(0x49ea30,0x49eb50),(0x49e9a0,0x49ea00)]:
 ha=rd(a,64).hex(); hb=rd(b,64).hex()
 # first c3/c2 ret position
 def retlen(h):
  bs=bytes.fromhex(h)
  for i in range(0,len(bs)-1):
   if bs[i]==0xc2: return i+2
   if bs[i]==0xc3: return i+1
  return None
 la,lb=retlen(ha),retlen(hb)
 print(hex(a),hex(b),'lens',la,lb,'equal',ha[:la*2]==hb[:lb*2] if la and lb else None,'hexA',ha[:la*2] if la else '', 'hexB',hb[:lb*2] if lb else '')
# file hygiene and result sha256
for p in [ROOT/'_r297/cardA/result.txt',ROOT/'_r297/cardB/result.txt',ROOT/'_r297/cardA/SUMMARY_A.md',ROOT/'_r297/cardB/SUMMARY_B.md',ROOT/'_r297/cardA/evidence.py',ROOT/'_r297/cardB/evidence.py']:
 d=p.read_bytes(); print('FILE',p.relative_to(ROOT),'sha',sha_file(p),'CR',d.count(b'\r'),'BT',d.count(b'`'),'LF',d.count(b'\n'))
print('SELF',sha_file(Path(__file__)))
