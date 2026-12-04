#!/usr/bin/env python3
# R297 lead rule-D independent recomputation. Static only. One TSV pass, small PE reads.
import hashlib, struct, json, bisect
from pathlib import Path
from collections import Counter
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; PE=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
EX={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'}
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(1<<20),b''): h.update(b)
 return h.hexdigest()
ts=sha(TSV); ps=sha(PE); ss=sha(SYM)
print('HASH tsv',ts,ts==EX['tsv'],'pe',ps,ps==EX['pe'],'sym',ss)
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
arrays={}; meta={}
for va_s in want:
 va=int(va_s,16); arr=recs.get(va_s)
 if not arr: continue
 name,r=arr[0]; slots=[d32(va+4*i) for i in range(7)]; arrays[va]=slots
 meta[va]=(name,r,r.get('bases'),d32(va-4),[int(x,16) for x in r['vfuncs']])
 print('VT',va_s,'class',name,'bases',r.get('bases'),'rtti',hex(d32(va-4)),'rtti_sec',sec_of(d32(va-4)),'slots',[hex(x) for x in slots],'sym_match',sum(a==b for a,b in zip(slots,meta[va][4])),'all_text',all(sec_of(x)=='.text' for x in slots))
print('SHARED_MATRIX')
tot=0
for a in sorted(arrays):
 for b in sorted(arrays):
  if a>=b: continue
  pairs=[(i,hex(x)) for i,x in enumerate(arrays[a]) for y in arrays[b] if x is not None and x==y]
  tot+=len(pairs)
  if pairs: print(hex(a),hex(b),pairs)
print('SHARED_TOTAL',tot,'verdict',('H1' if tot==0 else 'H2'))
fake=0x7e5c08; fa=[d32(fake+4*i) for i in range(7)]
print('FAKE',hex(fake),'rec',any(str(r.get('vtable_va','')).upper()=='%08X'%fake for rr in recs.values() for _,r in rr),'eq_any',fa in arrays.values())
# single streaming pass over TSV
rows=[]; nrows=0; toks={f'0x{x:x}':x for x in [0x7e5bc4,0x7e5be4,0x7e5c04,0x7e5c24]}; counts=Counter()
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  nrows+=1; p=line.rstrip('\n').split('\t')
  if len(p)<4: continue
  try: a=int(p[0],16)
  except: continue
  ops=p[3].lower()
  for tok,v in toks.items():
   if tok in ops: counts[v]+=1
  rows.append((a,p[1],p[2],p[3]))
print('TSV_ROWS',nrows,'COUNTS',{hex(k):counts[k] for k in sorted(counts)})
by={r[0]:r for r in rows}; adds=sorted(by)
store_sites=[0x49eceb,0x49ee16,0x49efa6,0x49eff6]
shared=[0x49ea30,0x49eb50,0x49e9a0,0x49ea00]
print('EXACT_ROWS')
for t in shared+store_sites:
 i=bisect.bisect_left(adds,t); r=by.get(t)
 print(hex(t),'exact',i<len(adds) and adds[i]==t,'row',r[1:] if r else None,'pe',rd(t,8).hex())
print('BODY_FIRST_64')
for t in shared:
 i=bisect.bisect_left(adds,t); body=[]
 for r in rows[i:i+64]:
  if r[2]=='ret': body.append((hex(r[0]),r[1],r[2],r[3])); break
  body.append((hex(r[0]),r[1],r[2],r[3]))
 writes=[x for x in body if any(f in x[3] for f in ['[ecx +','[edx +']) and x[2] in ('mov','add','sub','xor','and','or')]
 calls=[x for x in body if x[2]=='call']; rets=[x for x in body if x[2]=='ret']
 print(hex(t),'len',len(body),'writes',writes,'calls',calls,'ret',rets)
print('CALL_SITES_TO_TARGETS')
tset=set(shared+store_sites)
for r in rows:
 if r[2]=='call':
  op=r[3].lower()
  if any(f'0x{x:x}' in op for x in tset): print(hex(r[0]),r[1],r[2],r[3])
print('STORE_CONTEXT')
for t in store_sites:
 i=bisect.bisect_left(adds,t)
 sig=[]
 for r in rows[i+1:i+24]:
  if r[2]=='ret': break
  if '[esi' in r[3] and r[2] in ('mov','add','sub','xor','and','or'): sig.append((r[2],r[3]))
  if r[2]=='call': sig.append(('call',r[3]))
 print(hex(t),'sig',sig)
print('CTRL',rd(0x49ee16,6).hex(),rd(0x49eff6,6).hex(),rd(0x49ea30,3).hex(),rd(0x49e9a0,3).hex(),rd(0x49ee17,6).hex())
print('SELF',Path(__file__).name,sha(Path(__file__)))
