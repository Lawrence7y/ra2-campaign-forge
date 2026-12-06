#!/usr/bin/env python3
"""R304 rule-D lead recompute of executor and auditor claims. One TSV pass plus bounded PE reads."""
import hashlib, struct, pefile, pathlib
B=pathlib.Path('/home/t628/projects/ra2-campaign-forge/')
TSV=B/'_r281_lead/insn.tsv'; EXE=B/'ra2bench/gamemd.exe'
pe=pefile.PE(str(EXE)); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def rb(va,n):
 r=va-BASE
 for v,sz,ptr in SECS:
  if v<=r<v+sz:
   o=ptr+r-v
   if 0<=o<len(RAW): return RAW[o:o+n]
 return None
def sha(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()
CK=[]
def ck(n,ok,d=''):
 CK.append((n,bool(ok))); print(('PASS' if ok else 'FAIL'),n,d)
# hashes
ck('pe_sha',sha(EXE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('tsv_sha',sha(TSV)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
# one streaming pass: collect calls, store rows, and 0x5be9a0..0x5be9c0 rows
call_targets={0x7d0f45:[],0x7cfe1c:[],0x7d0f46:[],0x7cfe1d:[]}
store_addrs=[0x410174,0x41017b,0x4101c2,0x4101c9,0x5be9bd,0x6cfe3c]
store_rows={a:[] for a in store_addrs}
near=[]; n=0
with TSV.open('rb') as f:
 for raw in f:
  n+=1
  p=raw.rstrip(b'\r\n').decode('utf-8','replace').split('\t')
  if len(p)<4: continue
  try: a=int(p[0],16); bb=bytes.fromhex(p[1])
  except ValueError: continue
  m,ops=p[2],p[3]
  if m in ('call','jmp') and len(bb)>=5 and bb[0] in (0xe8,0xe9):
   tgt=a+len(bb)+struct.unpack('<i',bb[1:5])[0]
   if m=='call' and tgt in call_targets: call_targets[tgt].append(a)
  if a in store_rows: store_rows[a].append((a,bb.hex(),m,ops))
  if 0x5be9a0<=a<=0x5be9c0: near.append((a,bb.hex(),m,ops))
ck('rows_1392706',n==1392706,str(n))
ck('cmp_3_calls',sorted(call_targets[0x7d0f45])==[0x7c9745,0x7daaba,0x7daae2],str([hex(x) for x in call_targets[0x7d0f45]]))
ck('builder_1_call',call_targets[0x7cfe1c]==[0x7cfbdf],str([hex(x) for x in call_targets[0x7cfe1c]]))
ck('fake_cmp_zero',not call_targets[0x7d0f46])
ck('fake_builder_zero',not call_targets[0x7cfe1d])
for a in store_addrs:
 ck('store_row_%x'%a,len(store_rows[a])==1 and store_rows[a][0][2]=='mov',str(store_rows[a]))
# auditor B2 defect: true first decoded row after previous ret
first=min(a for a,_,_,_ in near if a>=0x5be9a5)
prev_rets=[a for a,_,m,_ in near if m=='ret' and a<first]
last_ret=max(prev_rets) if prev_rets else None
ck('B2_first_row_5be9a7',first==0x5be9a7,hex(first))
ck('B2_claimed_start_absent',not any(a==0x5be9a5 for a,_,_,_ in near))
ck('B2_prev_ret_5be9a4',last_ret==0x5be9a4,hex(last_ret) if last_ret else 'none')
# PE rel32 recompute for four call anchors
for va,exp in [(0x7c9745,0x7d0f45),(0x7daaba,0x7d0f45),(0x7daae2,0x7d0f45),(0x7cfbdf,0x7cfe1c)]:
 b=rb(va,5); tgt=va+5+struct.unpack('<i',b[1:5])[0] if b and b[0]==0xe8 else None
 ck('PE_rel32_%x'%va,tgt==exp,'target=%s'%(hex(tgt) if tgt else None))
print('CHECKS',len(CK),'PASS',sum(1 for _,ok in CK if ok))
