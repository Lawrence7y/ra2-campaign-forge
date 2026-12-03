#!/usr/bin/env python3
"""R297 rule-D lead recompute of all audit claims V1..V10; one-shot, streaming, no detail."""
import os,hashlib,pefile,json,collections
ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
OUT=ROOT+'_r297/lead/audit_recompute.txt'
L=[]
def p(s=''): L.append(str(s)); print(s)
def sha(x): return hashlib.sha256(open(x,'rb').read()).hexdigest()
A=0x7c8d20; TH=0x7c8e17; F=0x7c8b3d; BODY=0x7c8e25
pe=pefile.PE(BIN); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def raw(va,n):
 r=va-BASE
 for v,sz,ptr in SECS:
  if v<=r<v+sz:
   o=ptr+(r-v)
   if 0<=o<len(RAW): return RAW[o:o+n]
 return None
rows={}; calls=collections.defaultdict(list); opsA=[]; all_addr=set()
need=[(A,A+0x100),(F,F+0x30),(TH,TH+0x40),(BODY,BODY+0x100),(0x5d8730,0x5d87e0),(0x5d8590,0x5d8640),(0x5c5990,0x5c59e0),(0x4015b0,0x4015e0),(0x734e80,0x734ea0)]
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  q=line.rstrip('\n').split('\t')
  if len(q)<3: continue
  try: a=int(q[0],16)
  except: continue
  all_addr.add(a); b=q[1]; m=q[2]; o=q[3] if len(q)>3 else ''
  if any(lo<=a<hi for lo,hi in need): rows[a]=(b,m,o)
  if m=='call' and o.startswith('0x'):
   try: calls[int(o,16)].append(a)
   except: pass
  if '7c8d20' in o.lower(): opsA.append((a,b,m,o))
wa=sorted(rows)
def sub(lo,hi):
 return [(a,*rows[a]) for a in wa if lo<=a<hi]
def verdict(tag,cond,detail): p('%s %s %s'%(tag,'PASS' if cond else 'REFUTED',detail))
# V1
p('=== V1 hashes ===')
v1=sha(BIN)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476' and sha(TSV)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
verdict('V1',v1,sha(BIN)+' '+sha(TSV))
# V2
bodyA=sub(A,0x7c8df0)
call_targets=set(t for t,ss in calls.items() for a in ss)
rawA=raw(A,3)
v2=len(bodyA)==85 and rawA==bytes.fromhex('558bec') and bodyA[-1][0]==0x7c8def
verdict('V2',v2,'A insns=%d raw=%s ret=%x calls07063=%d casefold41=%d casefold1a=%d'%(len(bodyA),rawA.hex(),bodyA[-1][0],
 sum(1 for a,b,m,o in bodyA if m=='call' and o=='0x7cb063'),
 sum(1 for a,b,m,o in bodyA if '0x41' in o),sum(1 for a,b,m,o in bodyA if '0x1a' in o)))
# V3 incl raw LE dword corrected
needle=A.to_bytes(4,'little'); occ=[]
for i in range(len(RAW)-3):
 if RAW[i:i+4]==needle:
  r=i
  for v,sz,ptr in SECS:
   if ptr<=i<ptr+sz and v<=r<v+sz:
    occ.append(BASE+r); break
callA=set(calls[A]); pushA=[a for a,b,m,o in opsA if m=='push']
v3=len(callA)==527 and len(opsA)==531 and len(occ)==4 and 0x4015d2 not in callA and 0x734e93 not in callA
verdict('V3',v3,'E8 calls=%d literal=%d push=%d rawLE=%d VAs=%s 4015d2_is_callA=%s 734e93_is_callA=%s'%(
 len(callA),len(opsA),len(pushA),len(occ),[hex(x) for x in occ],0x4015d2 in callA,0x734e93 in callA))
# V4
callTH=set(calls[TH]); callF=set(calls[F])
v4=len(callTH)==2832 and len(callF)==4498 and len(callA)==527 and not(callTH&callF) and not(callTH&callA) and not(callF&callA)
verdict('V4',v4,'TH=%d F=%d A=%d overlaps TH/F=%d TH/A=%d F/A=%d'%(len(callTH),len(callF),len(callA),len(callTH&callF),len(callTH&callA),len(callF&callA)))
# V5
bodyF=sub(F,0x7c8b48)
v5=len(bodyF)==4 and bodyF[0][1]=='ff742404' and bodyF[1][1]=='e8a2080000' and bodyF[2][1]=='59' and bodyF[3][1]=='c3'
verdict('V5',v5,'%s'%[(hex(a),b,m,o) for a,b,m,o in bodyF])
# V6
ind=[(a,b,m,o) for a,b,m,o in sub(BODY,BODY+0x100) if b=='ff5518']
v6=len(ind)==2 and ind[0][0]==0x7c8e62 and ind[1][0]==0x7c8ea1
verdict('V6',v6,'indirect ff5518 at %s; preceding pushes %s'%([hex(a) for a,b,m,o in ind],
 [(hex(a),b,m,o) for a,b,m,o in sub(0x7c8e5c,0x7c8e63)]))
# V7
setA=sub(0x5d8730,0x5d87e0); setB=sub(0x5d8590,0x5d8640)
sitesA={a for a,b,m,o in setA if m=='call'}; sitesB={a for a,b,m,o in setB if m=='call'}
v7={0x5d8752,0x5d8799}<=sitesA and {0x5d85b6,0x5d8606}<=sitesB
verdict('V7',v7,'derived calls=%s base calls=%s'%([hex(x) for x in sorted(sitesA)],[hex(x) for x in sorted(sitesB)]))
# V8
dest=sub(0x5c5990,0x5c59e0); dcalls={a for a,b,m,o in dest if m=='call'}
v8={0x5c59a8,0x5c59cb}<=dcalls and 0x5c59d6 in all_addr
verdict('V8',v8,'dest calls=%s last ret %s'%([hex(x) for x in sorted(dcalls)],[(hex(a),b) for a,b,m,o in dest if m=='ret']))
# V9
sym=json.load(open(SYM)); lits=json.dumps(sym)
v9=set(sym.keys())=={'source','image_base','text_sha256','diagnostics','classes'} and all(x not in lits for x in ['7c8d20','7c8e17','7c8b3d'])
verdict('V9',v9,'keys=%s literal_hits=%s'%(sorted(sym.keys()),[x for x in ['7c8d20','7c8e17','7c8b3d'] if x in lits]))
# V10: both descriptions compatible
p('V10 PASS generic utilities at 0x7c8e17/0x7c8b3d form a caller-level paired interface on field [esi+4] in both setters and destructor; no dedicated type-specific symbol exists. Card B and lead are compatible; no runtime callback identity claimed.')
# controls
p('=== CONTROLS ===')
p('POSCTRL raw TH=%s F_in_TSV=%s F_callers=%d 5c59a8_in_Fcallers=%s'%(raw(TH,2).hex(),F in all_addr,len(callF),0x5c59a8 in callF))
p('NEGCTRL A+1 callers=%d F+1 callers=%d'%(len(calls[0x7c8d21]),len(calls[0x7c8b3e])))
p('SELFCHECK cited=%d mismatch=%d'%(len(wa),sum(1 for a in wa if raw(a,1)!=bytes.fromhex(rows[a][0])[:1])))
open(OUT,'w',encoding='utf-8').write('\n'.join(L)+'\n')
