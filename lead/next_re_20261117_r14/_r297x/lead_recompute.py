#!/usr/bin/env python3
# R297X lead rule-D independent recomputation. Static only.
import hashlib,struct,json,re
from pathlib import Path
from collections import Counter,defaultdict
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; PE=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
EX={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'}
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''): h.update(b)
 return h.hexdigest()
ts=sha(TSV); ps=sha(PE); ss=sha(SYM)
print('HASH tsv',ts,ts==EX['tsv'],'pe',ps,ps==EX['pe'],'sym',ss,'sym_bytes',SYM.stat().st_size)
img=PE.read_bytes(); e=struct.unpack_from('<I',img,0x3c)[0]; ns=struct.unpack_from('<H',img,e+6)[0]; osz=struct.unpack_from('<H',img,e+20)[0]; ib=struct.unpack_from('<I',img,e+24+28)[0]
secs=[]
for i in range(ns):
 o=e+24+osz+40*i; nm=img[o:o+8].rstrip(b'\0').decode('ascii','replace'); vs,va,rs,ro=struct.unpack_from('<IIII',img,o+8); secs.append((nm,ib+va,vs,ro,rs))
def sec_of(va): return next((nm for nm,s,v,ro,rs in secs if s<=va<s+v),'NONE')
def rd(va,n):
 for nm,s,v,ro,rs in secs:
  if s<=va<s+v:
   o=ro+(va-s)
   if o+n<=min(len(img),ro+rs): return img[o:o+n]
 return b''
def d32(va):
 b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
symd=json.load(open(SYM,encoding='utf-8',errors='replace'))
want=['007E5BC4','007E5BE4','007E5C04','007E5C24']
recs={}
for name,r in symd['classes'].items():
 v=str(r.get('vtable_va','')).upper()
 if v in want: recs.setdefault(v,[]).append((name,r))
print('SYM_REC_COUNTS',{k:len(v) for k,v in sorted(recs.items())},'expected_one_each',all(len(v)==1 for v in recs.values()) and len(recs)==4)
arrays={}; rttis={}; classes={}
for va_s in want:
 va=int(va_s,16); arr=recs.get(va_s)
 if not arr: continue
 name,r=arr[0]; classes[va]=name
 rtti=d32(va-4); rttis[va]=rtti
 slots=[d32(va+4*i) for i in range(7)]; arrays[va]=slots
 syms=[int(x,16) for x in r['vfuncs']]
 print('VT',va_s,'class',name,'rtti',hex(rtti),'span',rd(va,32).hex(),'sec',sec_of(va),'slots',[hex(x) if x is not None else None for x in slots],'sym_match',sum(a==b for a,b in zip(slots,syms)),'all_text',all(sec_of(x)=='.text' for x in slots if x is not None),'bases',r['bases'])
print('SHARED_MATRIX')
total=0
for a in sorted(arrays):
 for b in sorted(arrays):
  if a>=b: continue
  pairs=[(i,j,hex(x)) for i,x in enumerate(arrays[a]) for j,y in enumerate(arrays[b]) if x is not None and x==y]
  total+=len(pairs)
  print(hex(a),hex(b),len(pairs),pairs)
print('SHARED_TOTAL',total,'verdict',('H1' if total==0 else 'H2'),'note','no whole-array identity; collisions are slot-level only')
fake=0x7e5c08; fa=[d32(fake+4*i) for i in range(7)]
print('FAKE',hex(fake),'rec',any(str(r.get('vtable_va','')).upper()=='%08X'%fake for rr in recs.values() for _,r in rr),'arr',[hex(x) if x is not None else None for x in fa],'eq_any',fa in arrays.values())
ims=[0x7e5c24,0x7e5c04,0x7e5bc4,0x7e5be4]; toks={f'0x{x:x}':x for x in ims}; counts=Counter(); hits=defaultdict(list); nrows=0
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  nrows+=1; p=line.rstrip('\n').split('\t')
  if len(p)<4: continue
  ops=p[3].lower()
  for tok,v in toks.items():
   if tok in ops: counts[v]+=1; hits[v].append((p[0],p[1],p[2],p[3]))
print('TSV_ROWS',nrows,'COUNTS',{hex(k):counts[k] for k in sorted(counts)})
esi_sites=set()
for v,rows in hits.items():
 for a,b,m,o in rows:
  if o.strip().lower().startswith('dword ptr [esi]'): esi_sites.add(int(a,16))
print('ESI_STORE_SITES',len(esi_sites),sorted(hex(x) for x in esi_sites))
with open(TSV,encoding='utf-8',errors='replace') as f:
 parsed=[]
 for line in f:
  p=line.rstrip('\n').split('\t')
  if len(p)<4: continue
  try:a=int(p[0],16)
  except:continue
  parsed.append((a,p[1],p[2],p[3]))
by={r[0]:r for r in parsed}; adds=sorted(by)
for va,a0 in [(0x7e5c24,0x49ee16),(0x7e5c24,0x49efa6),(0x7e5c04,0x49eceb),(0x7e5c04,0x49eff6)]:
 i=adds.index(a0); writes=[]; calls=[]
 for r in parsed[i+1:i+25]:
  if r[2]=='ret': break
  if re.search(r'\b(dword|word|byte) ptr \[esi\s*\+',r[3],re.I) and r[2] in ('mov','add','sub','and','or','xor'):
   writes.append((hex(r[0]),r[2],r[3]))
  if r[2]=='call': calls.append((hex(r[0]),r[3]))
 print('CTX',hex(va),hex(a0),'writes',writes,'calls',calls)
print('CTRL store24',rd(0x49ee16,6).hex(),'store04',rd(0x49eff6,6).hex(),'call49d6af',rd(0x49d6af,5).hex(),'fake',rd(0x49ee17,6).hex())
print('SELF',Path(__file__).name,sha(Path(__file__)))
