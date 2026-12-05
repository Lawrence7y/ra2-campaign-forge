#!/usr/bin/env python3
"""R323 owner-87cb98 fourth batched pass: outer call chain + TLS init + entry verification."""
import hashlib, os, re, struct, json
ROOT="/home/t628/projects/ra2-campaign-forge"; TSV=os.path.join(ROOT,'_r281_lead','insn.tsv')
PEF=os.path.join(ROOT,'ra2bench','gamemd.exe'); SYM=os.path.join(ROOT,'out','reverse','symbols.json')
OUT=os.path.join(ROOT,'_r323','owner87cb98','result4.txt'); IB=0x400000
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()
H={p:sha(p) for p in (TSV,PEF,SYM)}
L=[]
def emit(s=''): L.append(s)
import pefile
pe=pefile.PE(PEF,fast_load=False); d=pe.__data__
def off(va):
 r=va-IB
 for s in pe.sections:
  vs=max(s.Misc_VirtualSize,s.SizeOfRawData)
  if s.VirtualAddress<=r<s.VirtualAddress+vs: return s.PointerToRawData+(r-s.VirtualAddress)
 return None
# exact rel32 edges to targets
T=[0x7DC703,0x7CD904,0x7D482C,0x7D4A10,0x7D4975,0x7D58F0,0x7D140B,0x7D13F8]
edge={v:[] for v in T}; tok={v:[] for v in T+[0x87C7A8]}
pat=re.compile(r'(?<![0-9a-f])('+'|'.join('%x'%v for v in tok)+r')(?![0-9a-f])',re.I)
KEEP=[(0x7D1350,0x7D140B),(0x7D4970,0x7D4A20),(0x7DC6E0,0x7DC710),(0x7CD8F0,0x7CD910)]
rows={}; n=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
 for line in f:
  n+=1; p=line.rstrip('\n').split('\t')
  if len(p)<4: continue
  a=int(p[0],16); b=p[1]; m=p[2]; o=p[3]
  if any(lo<=a<hi for lo,hi in KEEP): rows[a]=(b,m,o)
  for mt in pat.finditer(o):
   v=int(mt.group(1),16); tok[v].append((a,b,m,o))
  if m in ('call','jmp') and len(b)>=10 and b[:2] in ('e8','e9'):
   rel=int.from_bytes(bytes.fromhex(b[2:10]),'little',signed=True); t=(a+5+rel)&0xffffffff
   if t in edge: edge[t].append((a,m,b))
emit('=== R323 OWNER-87CB98 FOURTH PASS ===')
emit('rows %d hashes %s %s %s'%(n,H[TSV][:16],H[PEF][:16],H[SYM][:16]))
emit('')
emit('=== OUTER CALL CHAIN EDGES ===')
for v in T: emit('0x%x E8/E9 %d: %s'%(v,len(edge[v]),' '.join('0x%x(%s)'%(x[0],x[1]) for x in edge[v])))
emit('')
emit('=== TLS INIT REGION 0x7d1350..0x7d140a ===')
for a in sorted(rows):
 if 0x7D1350<=a<0x7D140B:
  b,m,o=rows[a]; emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== BOUNDARY VERIFICATION 0x7d4970..0x7d4a1f ===')
for a in sorted(rows):
 if 0x7D4970<=a<0x7D4A20:
  b,m,o=rows[a]; emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== CALLER-OF-CALLER WINDOWS ===')
for lo,hi in [(0x7DC6E0,0x7DC710),(0x7CD8F0,0x7CD910)]:
 emit('range 0x%x..0x%x'%(lo,hi))
 for a in sorted(rows):
  if lo<=a<hi:
   b,m,o=rows[a]; emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== TOKEN HITS ===')
for v,h in tok.items():
 if h:
  emit('0x%x %d'%(v,len(h)))
  for a,b,m,o in h: emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== PE ANCHORS ===')
for v in [0x7D1350,0x7D1395,0x7D13F8,0x7D4970,0x7D4975,0x7D4A0D,0x7D4A10,0x7DC703,0x7CD904,0x87C7A8]:
 o=off(v); b=d[o:o+16] if o is not None else None
 emit('0x%x off %s bytes %s'%(v,hex(o) if o is not None else 'NONE',b.hex() if b else 'NONE'))
with open(OUT,'w',encoding='utf-8',newline='\n') as f: f.write('\n'.join(L)+'\n')
x=open(OUT,'rb').read(); print('wrote %s bytes=%d lines=%d CR=%d backticks=%d'%(OUT,len(x),len(L),x.count(b'\r'),x.count(b'`')))
print('done')
