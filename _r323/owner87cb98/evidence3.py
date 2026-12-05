#!/usr/bin/env python3
"""R323 owner-87cb98 third batched pass: IAT names, owner object, outer callers."""
import hashlib, json, os, re, struct
from collections import defaultdict
ROOT="/home/t628/projects/ra2-campaign-forge"
TSV=os.path.join(ROOT,"_r281_lead","insn.tsv")
PEF=os.path.join(ROOT,"ra2bench","gamemd.exe")
SYM=os.path.join(ROOT,"out","reverse","symbols.json")
OUT=os.path.join(ROOT,"_r323","owner87cb98","result3.txt")
IB=0x400000
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()
H={p:sha(p) for p in (TSV,PEF,SYM)}
L=[]
def emit(s=""): L.append(s)
sym=json.load(open(SYM,encoding='utf-8')); classes=sym['classes']
import pefile
pe=pefile.PE(PEF,fast_load=False); data=pe.__data__
def off(va):
 r=va-IB
 for s in pe.sections:
  vs=max(s.Misc_VirtualSize,s.SizeOfRawData)
  if s.VirtualAddress<=r<s.VirtualAddress+vs:
   return s.PointerToRawData+(r-s.VirtualAddress),s.Name.rstrip(b'\x00').decode(errors='replace')
 return None,None
def rd(va,n):
 o,sn=off(va); return (data[o:o+n],sn) if o is not None and o+n<=len(data) else (None,sn)
def u32(va):
 b,_=rd(va,4); return struct.unpack('<I',b)[0] if b else None
def cstr(va,n=100):
 b,sn=rd(va,n)
 if not b: return None,sn
 z=b.find(b'\x00'); return b[:z].decode('latin-1',errors='replace'),sn
# imports
imports={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
 for i in e.imports:
  if i.name: imports[i.address]=(e.dll.decode(errors='replace'),i.name.decode(errors='replace'))
# token addresses
IATS=[0x7E1200,0x7E12B8,0x7E12AC,0x7E11D0,0x7E12B4,0x7E12E0,0x7E1200,0x7E11F4,0x7E11E8,0x7E11EC,0x7E12EC]
probe=[0x7DC703,0x7CD904,0x7D13F8,0x7D3374,0x7CD917,0x87C7A8,0x87C2A8,0x87CB20,0x7D482C,0x7D4975,0x7D4A10,0x7D58F0]
tk={}
for v in probe+[0x7D4B92,0x7D5A2E]: tk['%x'%v]=v
pat=re.compile(r'(?<![0-9a-f])('+'|'.join(sorted(tk,key=len,reverse=True))+r')(?![0-9a-f])',re.I)
hits={v:[] for v in tk.values()}
# ranges retained
KEEP=[(0x7DC6C0,0x7DC7A0),(0x7CD880,0x7CD930),(0x7D13F8,0x7D140B),(0x7D3374,0x7D33B0),
      (0x7CD917,0x7CD9F5),(0x7D482C,0x7D4975),(0x7D4975,0x7D4A10),(0x7D4A10,0x7D4B92),(0x7D58F0,0x7D5A2E)]
rows={}; n=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
 for line in f:
  n+=1; p=line.rstrip('\n').split('\t')
  if len(p)<4: continue
  a=int(p[0],16); b=p[1]; m=p[2]; o=p[3]
  if any(lo<=a<hi for lo,hi in KEEP): rows[a]=(b,m,o)
  for mt in pat.finditer(o):
   v=tk[mt.group(1).lower()]; hits[v].append((a,b,m,o))
def body(start,cap=100):
 out=[]
 for a in sorted(rows):
  if a<start: continue
  if len(out)>=cap: break
  b,m,o=rows[a]; out.append((a,b,m,o))
  if m=='ret' and b[:2] in ('c3','c2'): break
 return out
emit('=== R323 OWNER-87CB98 THIRD PASS ===')
emit('TSV rows %d hashes %s %s %s'%(n,H[TSV][:16],H[PEF][:16],H[SYM][:16]))
emit('')
emit('=== IAT RESOLUTION ===')
for v in sorted(set(IATS)):
 emit('IAT 0x%x -> %s'%(v,imports.get(v,'NOT IMPORTED')))
emit('')
emit('=== GLOBAL POINTER / STRING TARGETS ===')
for v in [0x87C7A8,0x87C2A8,0x87CB20,0x87C7A8]:
 uv=u32(v); s,sn=cstr(uv) if uv else (None,None)
 b,_=rd(v,16); emit('global 0x%x dword 0x%x bytes %s deref_string %r'%(v,uv if uv is not None else 0,b.hex() if b else 'NONE',s))
for v in [0x87CB98,0x87CB9C,0x87CBA0,0x87CBA4]:
 emit('global 0x%x = 0x%x'%(v,u32(v)))
emit('')
emit('=== SYMBOL EXACT LOOKUP ===')
for v in probe:
 exact=[]
 for cn,c in classes.items():
  for k in ('vtable_va','col_va','type_descriptor_va'):
   x=c.get(k); xv=int(x,16) if isinstance(x,str) else x
   if xv==v: exact.append((cn,k))
  for i,x in enumerate(c.get('vfuncs',[])):
   xv=int(x,16) if isinstance(x,str) else x
   if xv==v: exact.append((cn,'vfunc[%d]'%i))
 emit('0x%x exact %d %s'%(v,len(exact),exact))
emit('')
emit('=== BOUNDED BODIES OF OUTER CALLERS AND SUPPORT ===')
for st in [0x7DC703,0x7CD904,0x7D13F8,0x7D3374,0x7CD917]:
 rr=body(st)
 emit('BODY 0x%x rows %d last 0x%x'%(st,len(rr),rr[-1][0] if rr else 0))
 for a,b,m,o in rr: emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== TOKEN HITS ===')
for v,h in hits.items():
 if h:
  emit('0x%x count %d'%(v,len(h)))
  for a,b,m,o in h: emit('  0x%x\t%s\t%s\t%s'%(a,b,m,o))
emit('')
emit('=== STRUCTURE NOTES ===')
emit('0x7d140b owner-object source: IAT 0x7e1200=%s, 0x7e12b8=%s, 0x7e12ac=%s, 0x7e11d0=%s, 0x7e12b4=%s'%tuple(imports.get(v,('?','?'))[1] for v in (0x7e1200,0x7e12b8,0x7e12ac,0x7e11d0,0x7e12b4)))
emit('0x7d482c/0x7d4a10/0x7d58f0 all call 0x7d140b then use [esi+0x50] as table pointer argument to helper')
emit('0x7cd9f5/0x7cda56 index array base 0x87c2a8; 0x7c9430 heap param 0xb782c4')
with open(OUT,'w',encoding='utf-8',newline='\n') as f: f.write('\n'.join(L)+'\n')
d=open(OUT,'rb').read()
print('wrote %s bytes=%d lines=%d CR=%d backticks=%d'%(OUT,len(d),len(L),d.count(b'\r'),d.count(b'`')))
print('IATs resolved %d/%d'%(sum(1 for v in set(IATS) if v in imports),len(set(IATS))))
print('done')
