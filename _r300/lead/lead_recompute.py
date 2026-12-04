from pathlib import Path
import hashlib, json, struct, sys, re
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
pe=(ROOT/'ra2bench/gamemd.exe').read_bytes()
tsvpath=ROOT/'_r281_lead/insn.tsv'
sym=(ROOT/'out/reverse/symbols.json').read_bytes()
peh=hashlib.sha256(pe).hexdigest(); tsh=hashlib.sha256(tsvpath.read_bytes()).hexdigest(); syh=hashlib.sha256(sym).hexdigest()
IB=0x400000
po=struct.unpack_from('<I',pe,0x3c)[0]
nsec=struct.unpack_from('<H',pe,po+6)[0]; osz=struct.unpack_from('<H',pe,po+20)[0]
secs=[]
for i in range(nsec):
 o=po+24+osz+40*i
 vs,va,rs,ro=struct.unpack_from('<IIII',pe,o+8)
 secs.append((va,max(vs,rs),ro))
def va2off(v):
 rva=v-IB
 for sva,span,ro in secs:
  if sva<=rva<sva+span: return ro+(rva-sva)
 return None
def rd(v,n):
 o=va2off(v); return None if o is None else pe[o:o+n]
checks=[]
def ck(name,cond,detail=''): checks.append((name,bool(cond),str(detail)))
ck('PE_SHA',peh=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',peh)
ck('TSV_SHA',tsh=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',tsh)
ck('SYM_SHA',syh=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',syh)
rows=[]
with tsvpath.open('rb') as tf:
  for ln,line in enumerate(tf,1):
    p=line.split(b'\t',3)
    if len(p)!=4: continue
    try: a=int(p[0],16)
    except ValueError: continue
    rows.append((ln,a,p[1].decode('ascii','replace'),p[2].decode('ascii','replace'),p[3].decode('ascii','replace')))
ck('ROW_COUNT',len(rows)==1392706,str(len(rows)))
by_addr={}
for r in rows: by_addr.setdefault(r[1],[]).append(r)
targets={'0x7cbec1':0x7cbec1,'0x7cbeca':0x7cbeca,'0x7d107d':0x7d107d,'0x7d0f45':0x7d0f45}
def strict_body(addr,limit=256):
 out=[]; cur=addr; seen=set()
 while cur is not None and len(out)<limit and cur not in seen:
  seen.add(cur); rr=by_addr.get(cur)
  if not rr: break
  r=rr[0]; out.append(r); mn=r[3].lower()
  if mn=='ret' or mn.startswith('ret '): break
  if mn=='jmp' or mn.startswith('jmp '):
   try: cur=int(r[4].split()[0],16)
   except (ValueError,IndexError): cur=None
   continue
  cur=cur+len(r[2])//2
 return out
body={k:strict_body(v) for k,v in targets.items()}
def e8_target(r):
 b=r[2].lower()
 if not b.startswith('e8') or len(b)!=10 or r[3].lower()!='call': return None
 rel=int(b[2:],16)
 if rel>=0x80000000: rel-=0x100000000
 return (r[1]+5+rel)&0xffffffff
tset=set(targets.values()); inmap={t:[] for t in tset}
for r in rows:
 t=e8_target(r)
 if t in tset: inmap[t].append(r[1])
inedges={k:inmap[t] for k,t in targets.items()}
call_rows=[r for r in rows if 0x7c970c<=r[1]<=0x7c9789 and r[3].lower()=='call']
edge_dests=[]
for r in call_rows:
 b=r[2].lower()
 if b.startswith('e8') and len(b)>=10:
  rel=int.from_bytes(bytes.fromhex(b[2:10]),'little')
  if rel>=0x80000000: rel-=0x100000000
  edge_dests.append((r[1],(r[1]+5+rel)&0xffffffff))
ck('EDGE_7C970C_TO_7D107D',(0x7c9718,0x7d107d) in edge_dests,str(edge_dests))
ck('FIVE_OUTGOING_EDGES',len(edge_dests)==5 and 0x7d107d in [d for _,d in edge_dests],str(edge_dests))
for k,v in body.items():
 ck('BODY_NONEMPTY_'+k,len(v)>0,str(len(v)))
 ck('BODY_BOUNDED_'+k,len(v)<=256,str(len(v)))
 ops=' '.join(x[4] for x in v).lower()
 ck('NO_SUBESP_'+k,'sub esp' not in ops,'')
 ck('NO_5518_'+k,'5518' not in ops,'')
 ck('NO_VT_LIT_'+k,not any(re.search(r'\b0x7e[0-9a-f]{4}\b',x[4].lower()) for x in v),'')
anchors={}
for k,t in targets.items():
 b=rd(t,32); anchors[k]=b.hex() if b else ''
 ck('ANCHOR32_'+k,len(anchors[k])==64,anchors[k])
for fake in (0x7cbec2,0x7d107e,0x7d0f46):
 ck('FAKE_ZERO_'+hex(fake),fake not in inmap and sum(1 for r in rows if r[2].lower().startswith('e8') and r[1]==fake)==0,'')
g1=[r for r in rows if 'b78bc0' in r[4].lower()]; g2=[r for r in rows if 'b78bbc' in r[4].lower()]
ck('G1_HITS',len(g1)==10,str(len(g1))); ck('G2_HITS',len(g2)==6,str(len(g2)))
for fake in ('b78bc1','b78bbd'):
 ck('FAKE_GLOBAL_'+fake,sum(1 for r in rows if fake in r[4].lower())==0,'')
for name,addr in [('7d107d',0x7d107d),('7d0f45',0x7d0f45),('7cf6b1',0x7cf6b1),('7cf77f',0x7cf77f)]:
 bb=strict_body(addr)
 w1=[r for r in bb if 'b78bc0' in r[4].lower()]; w2=[r for r in bb if 'b78bbc' in r[4].lower()]
 ck('BODY_'+name+'_EXISTS',len(bb)>0,str(len(bb)))
 ck('NO_GLOBAL_IN_'+name,len(w1)+len(w2)==0,f'w1={len(w1)} w2={len(w2)}')
 print('BODY',name,'rows',len(bb),'bytes',sum(len(r[2])//2 for r in bb))
for f in ('_r298/EVIDENCE_R298.md','_r299/EVIDENCE_R299_STATIC.md'):
 p=ROOT/f; ck('EVIDENCE_'+f.split('/')[0],p.exists() and p.stat().st_size>1000,'')
four={'r14':(ROOT/'lead/next_re_20261117_r14/R14_COMMON.md',1081,21175),'led':(ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337,52938),'lock':(ROOT/'lead/LEAD_LOCK',137,12868),'board':(ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md',0,212)}
for k,(p,cr,lf) in four.items():
 b=p.read_bytes(); ck('FOUR_'+k,b.count(b'\r')==cr and b.count(b'\n')==lf,f'cr={b.count(bytes([13]))} lf={b.count(bytes([10]))}')
ck('HAS_1583',b'## \xc2\xa71583' in four['led'][0].read_bytes(),'')
print('TARGETS',json.dumps({k:{'body_rows':len(v),'edgecount':len(inedges[k]),'first_src':inedges[k][:5],'outedges':sum(1 for r in v if r[2].lower().startswith('e8') and r[3].lower()=='call')} for k,v in body.items()}))
print('ANCHORS',json.dumps(anchors))
print('GLOBALS',len(g1),len(g2))
p=sum(1 for _,c,_ in checks if c); f=len(checks)-p
print('LEAD_RECOMPUTE',p,'PASS',f,'FAIL','TOTAL',len(checks))
for n,c,d in checks:
 if not c: print('FAIL',n,d)
sys.exit(0 if f==0 else 1)
