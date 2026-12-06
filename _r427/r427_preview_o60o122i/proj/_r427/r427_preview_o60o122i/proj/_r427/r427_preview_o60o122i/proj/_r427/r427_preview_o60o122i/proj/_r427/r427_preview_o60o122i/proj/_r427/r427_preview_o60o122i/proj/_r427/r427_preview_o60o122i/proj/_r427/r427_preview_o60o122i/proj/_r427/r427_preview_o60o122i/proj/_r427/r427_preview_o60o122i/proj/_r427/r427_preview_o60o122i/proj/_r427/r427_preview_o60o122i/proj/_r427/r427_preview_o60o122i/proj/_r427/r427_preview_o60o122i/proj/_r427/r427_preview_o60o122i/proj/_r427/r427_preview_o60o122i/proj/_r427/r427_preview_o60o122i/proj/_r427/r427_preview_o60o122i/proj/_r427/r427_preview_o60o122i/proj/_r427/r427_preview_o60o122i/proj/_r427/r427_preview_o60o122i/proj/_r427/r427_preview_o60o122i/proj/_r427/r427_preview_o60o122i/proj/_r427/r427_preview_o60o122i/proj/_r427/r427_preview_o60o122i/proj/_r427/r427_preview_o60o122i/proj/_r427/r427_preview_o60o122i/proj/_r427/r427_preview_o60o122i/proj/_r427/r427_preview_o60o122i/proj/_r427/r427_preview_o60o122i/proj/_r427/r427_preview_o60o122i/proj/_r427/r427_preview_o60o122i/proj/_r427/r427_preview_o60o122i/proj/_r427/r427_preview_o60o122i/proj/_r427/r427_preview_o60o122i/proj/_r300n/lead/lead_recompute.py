import hashlib,struct,re,sys,os
R='/home/t628/projects/ra2-campaign-forge'; os.chdir(R)
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
P=[]; F=[]
def ck(name,ok,detail=''):
 (P if ok else F).append(name); print(('PASS' if ok else 'FAIL'),name,detail)
# inputs
TSV='_r281_lead/insn.tsv'; PE='ra2bench/gamemd.exe'
ck('TSV_SHA',sha(TSV)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',sha(TSV))
ck('PE_SHA',sha(PE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(PE))
rows=[]
for l in open(TSV):
 p=l.rstrip('\n').split('\t'); rows.append(p)
ck('TSV_LINES',len(rows)==1392706,str(len(rows)))
# PE helpers
d=open(PE,'rb').read(); pe=struct.unpack_from('<I',d,0x3c)[0]; n=struct.unpack_from('<H',d,pe+6)[0]
osz=struct.unpack_from('<H',d,pe+20)[0]; o=pe+24; ib=struct.unpack_from('<I',d,o+28)[0]
secs=[]
for i in range(n):
 s=o+osz+i*40; vs,va,rs,pr=struct.unpack_from('<IIII',d,s+8); secs.append((va,vs,pr,rs))
def pbytes(va,k):
 for va0,vs,pr,rs in secs:
  if va0<=va-ib<va0+max(vs,rs):
   off=pr+(va-ib-va0); return d[off:off+k].hex()
 raise ValueError(hex(va))
anchorsA={0x7c9461:'e882720000',0x7d1063:'e880f6ffff',0x7d33df:'e804d3ffff',0x7d06e8:'a1c882b70085c0740fff7424',0x7d06f1:'ff742404ffd085c0597404',0x7d06f5:'ffd085c05974046a0158c3',0x7d06f7:'85c05974046a0158c333c0'}
anchorsB={0x7c8a93:'c70694957f00',0x7c8a99:'e8574f00008b76045985f674',0x7c8d8e:'6a13e8604c0000',0x7c8d90:'e8604c0000c7042401000000',0x7cd9f5:'558bec8b450856833c85a8c28700',0x7cda56:'558bec8b4508ff3485a8c28700'}
for tag,mp in [('A',anchorsA),('B',anchorsB)]:
 bad=[(hex(v),pbytes(v,len(x)//2),x) for v,x in mp.items() if pbytes(v,len(x)//2)!=x]
 ck('PE_ANCHOR_'+tag,not bad,str(bad))
# call recount
callsA=[(r[0],r[3]) for r in rows if len(r)>=4 and r[2]=='call' and r[3]=='0x7d06e8']
ck('CALLS_A',callsA==[('7c9461','0x7d06e8'),('7d1063','0x7d06e8'),('7d33df','0x7d06e8')],str(callsA))
ck('FAKE_A',sum(1 for r in rows if len(r)>=4 and r[2]=='call' and r[3]=='0x7d06e9')==0)
callsB=[r for r in rows if len(r)>=4 and r[2]=='call' and r[3] in ('0x7cd9f5','0x7cda56')]
from collections import Counter
cb=Counter(r[3] for r in callsB)
ck('CALLS_B',len(callsB)==126 and cb['0x7cd9f5']==55 and cb['0x7cda56']==71,str(dict(cb)))
ck('FAKE_B',sum(1 for r in rows if len(r)>=4 and r[2]=='call' and r[3]=='0x7cd9f6')==0)
# immediate histogram via card rule
idx={r[0]:i for i,r in enumerate(rows)}
hist=Counter()
for r in callsB:
 i=idx[r[0]]; got='none'
 for j in range(i-1,max(-1,i-9),-1):
  q=rows[j]
  if q[2] in ('call','ret'): break
  m=re.fullmatch(r'6a([0-9a-f]{2})',q[1]) if len(q)>1 else None
  if m and q[2]=='push': got=str(int(m.group(1),16)); break
 hist[got]+=1
expected={'19':35,'9':15,'25':15,'none':11,'8':10,'2':8,'1':6,'11':6,'17':6,'3':4,'12':3,'27':2,'13':2,'18':2,'21':1}
ck('HIST',dict(hist)==expected,str(sorted(hist.items(),key=lambda x:-x[1])))
non9=sum(v for k,v in hist.items() if k!='9'); none=hist['none']
ck('NON9_COUNT',non9==111 and none==11,'non9=%d none=%d (lead card premise 104/7 superseded)'%(non9,none))
# argument types at three callers
args=[]
for a in ['7c9461','7d1063','7d33df']:
 i=idx[a]; prev=rows[i-1]; nxt=rows[i+1]
 args.append((a,prev[2]+' '+prev[3],nxt[2]+' '+nxt[3]))
ck('ARGS_A',args[0][1]=='push dword ptr [esp + 4]' and all(x[1]=='push esi' for x in args[1:]) and all(x[2]=='test eax, eax' for x in args),str(args))
# file properties
for p in ['_r300n/cardA/result.txt','_r300n/cardA/SUMMARY_A.md','_r300n/cardB/result.txt','_r300n/cardB/SUMMARY_B.md','_r300n/audit/AUDIT.md']:
 b=open(p,'rb').read(); ck('LFBT_'+os.path.basename(p),b'\r' not in b and b'`' not in b,'cr=%d bt=%d'%(b.count(b'\r'),b.count(b'`')))
ra=sha('_r300n/cardA/result.txt'); rb=sha('_r300n/cardB/result.txt')
sa=open('_r300n/cardA/SUMMARY_A.md').read(); sb=open('_r300n/cardB/SUMMARY_B.md').read()
ck('HASH_A',ra in sa,ra)
ck('HASH_B',rb in sb,'actual='+rb+' summary_claims=7577f949...')
ck('VERDICT_A','H2' in sa and 'VERDICT: H2' in open('_r300n/cardA/result.txt').read())
ck('VERDICT_B','H2' in sb and 'VERDICT H2' in sb)
# audit recompute
au=open('_r300n/audit/AUDIT.md').read()
ck('AUDIT_PARTIAL','AUDIT_FINAL PARTIAL' in au and 'B4 FAIL' in au)
print('TOTAL PASS',len(P),'FAIL',len(F))
if F: print('FAILED',F)
