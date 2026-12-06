import json,struct,hashlib,pefile,sys
from pathlib import Path
B=Path('/home/t628/projects/ra2-campaign-forge')
d=(B/'ra2bench/gamemd.exe').read_bytes(); sp=B/'out/reverse/symbols.json'; s=json.loads(sp.read_text())
pe=pefile.PE(data=d); base=pe.OPTIONAL_HEADER.ImageBase
secnames=[]
secs=[]
for x in pe.sections:
 n=x.Name.rstrip(b'\0').decode();secnames.append(n)
 secs.append((n,base+x.VirtualAddress,base+x.VirtualAddress+max(x.Misc_VirtualSize,x.SizeOfRawData),x.PointerToRawData,x.SizeOfRawData))
def off(va):
 for n,a,b,o,z in secs:
  if a<=va<b and o+va-a<o+z:return o+va-a
def dw(va):
 o=off(va);return struct.unpack_from('<I',d,o)[0] if o is not None else None
def sec_of(va):
 for n,a,b,o,z in secs:
  if a<=va<b:return n
vft=int(s['diagnostics']['type_info_vftable_va'],16)
recs=[]
for name,c in s['classes'].items():
 try:vt=int(c['vtable_va'],16);col=int(c['col_va'],16);td=int(c['type_descriptor_va'],16)
 except Exception:continue
 if all(off(x) is not None for x in (vt,col,td)):recs.append((name,vt,col,td,c.get('bases',[])))
h2=[r for r in recs if dw(r[1]-4)==r[2] and dw(r[2]+12)==r[3] and dw(r[3])==vft]
chain=[r for r in recs if dw(r[2]+12)==r[3] and dw(r[3])==vft]
res=[r for r in chain if dw(r[1]-4)!=r[2]]
allcols={r[2] for r in recs};h2cols={r[2] for r in h2};tds={r[3] for r in recs};vts={r[1] for r in recs}
card=json.loads((B/'_r367/cardA/residual_structure.json').read_text());cr=card['residual_records']
T=[]
def chk(label,got,exp):T.append((label,got==exp,got,exp))
chk('gamemd sha256',hashlib.sha256(d).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('symbols sha256',hashlib.sha256(sp.read_bytes()).hexdigest(),'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
chk('raw classes',len(s['classes']),988)
chk('mapped_valid',len(recs),954)
chk('vt4_eq_col',sum(dw(r[1]-4)==r[2] for r in recs),866)
chk('col12_eq_td',sum(dw(r[2]+12)==r[3] for r in recs),954)
chk('td0_eq_vft',sum(dw(r[3])==vft for r in recs),954)
chk('h2_triple',len(h2),866)
chk('chain',len(chain),954)
chk('residual',len(res),88)
chk('failing_chain',len(recs)-len(chain),0)
chk('denominator',len(h2)+len(res)+len(recs)-len(chain),len(recs))
chk('distinct_X',len({dw(r[1]-4) for r in res}),88)
chk('X_member_any_COL',sum(dw(r[1]-4) in allcols for r in res),0)
chk('X_member_h2_COL',sum(dw(r[1]-4) in h2cols for r in res),0)
chk('X_plus12_any_td',sum(dw(dw(r[1]-4)+12) in tds for r in res),88)
chk('Xtd0_eq_vft',sum(dw(dw(dw(r[1]-4)+12))==vft for r in res),88)
chk('X_eq_vtable_minus4',sum(dw(r[1]-4)+4 in vts for r in res),0)
radius=64
nb=[r for r in res if any(abs(dw(r[1]-4)-c)<=radius for c in allcols)]
chk('X_in_COL_neighborhood',len(nb),48)
name2col={}
for name,c in s['classes'].items():
 try:v=int(c['col_va'],16)
 except Exception:continue
 name2col[name]=v
base_match=[r for r in res if any(name2col.get(b) is not None and abs(dw(r[1]-4)-name2col[b])<=64 for b in r[4])]
chk('base_resolves_owner',len(base_match),6)
# cross-check every JSON record's X, chain flags, classification against disk
byname={r[0]:r for r in res}
chk('JSON record count',len(cr),88)
chk('JSON names match disk',{r['name'] for r in cr},set(byname))
mis=[]
for j in cr:
 r=byname.get(j['name'])
 if not r:mis.append(j['name']);continue
 X=dw(r[1]-4)
 if j['X']!=X or j['vt']!=r[1] or j['col']!=r[2] or j['td']!=r[3]:mis.append(j['name']+':fields')
 if j['chain_flags']['col12_eq_td']!=True or j['chain_flags']['td0_eq_vftable']!=True or j['chain_flags']['vt4_eq_col']!=False:mis.append(j['name']+':flags')
 if j['X_member_any_recorded_col']!=(X in allcols):mis.append(j['name']+':member')
 if j['X_plus12_eq_any_recorded_td']!=(dw(X+12) in tds):mis.append(j['name']+':tdchain')
chk('JSON per-record field mismatches',len(mis),0)
# neighborhood flag cross-check
nbname=set(r[0] for r in nb)
chk('JSON neighborhood flags agree',sum(bool(r['X_in_COL_neighborhood']) for r in cr),len(nb))
chk('JSON neighborhood flag set',{r['name'] for r in cr if r['X_in_COL_neighborhood']},nbname)
# xref total recompute: count LE32 occurrences in raw file for each X
xs={dw(r[1]-4) for r in res}
tot=0
for x in xs:
 pat=struct.pack('<I',x);st=0
 while True:
  i=d.find(pat,st)
  if i<0:break
  tot+=1;st=i+1
  if st>len(d):break
chk('raw xref total all X',tot,94)
chk('JSON xref total sum',sum(card['xrefs'][str(x)]['total_capped'] for x in xs),94)
# inside-neighborhood xref check: any X-hit VA within radius of a recorded col
allcol_list=sorted(allcols)
inside=0
for r in res:
 x=dw(r[1]-4);pat=struct.pack('<I',x);st=0
 while True:
  i=d.find(pat,st)
  if i<0:break
  # map offset to VA
  for n,a,b,o,z in secs:
   if o<=i<o+z:
    va=a+i-o
    if any(abs(va-c)<=radius for c in allcol_list):inside+=1
    break
  st=i+1
  if st>len(d):break
chk('xref inside COL neighborhood',inside,0)
from collections import Counter
cls=Counter(r['classification'] for r in cr)
chk('classification embedded',cls['embedded'],6)
chk('classification separate',cls['separate'],39)
chk('classification inconclusive',cls['inconclusive'],43)
chk('classification sum',sum(cls.values()),88)
chk('card verdict H3',card['verdict'],'H3')
chk('all selftests pass',all(x['pass'] for x in card['selftests']),True)
# positive control known H2 record
h2r=h2[0];chk('positive control H2 vt4==col',dw(h2r[1]-4)==h2r[2],True)
# negative fake
fake=dw(res[0][1]-4)^0xA5A5A5A5
chk('negative fake not in COL',fake not in allcols,True)
chk('negative fake raw hits zero',d.find(struct.pack('<I',fake))<0,True)
# PE rejection
t=next(x for x in pe.sections if x.Name.startswith(b'.text'))
chk('mapping rejection past section end',off(base+pe.OPTIONAL_HEADER.SizeOfImage+16) is None,True)
print('LEAD RECOMPUTE CARD A R367')
for label,ok,got,exp in T:print(('PASS' if ok else 'FAIL'),label,'got=',got,'exp=',exp)
print('TOTAL',sum(x[1] for x in T),'/',len(T))
sys.exit(0 if all(x[1] for x in T) else 1)
