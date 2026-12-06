#!/usr/bin/env python3
# R302 lead independent recompute: one TSV stream + small PE reads.
import os,sys,hashlib,pefile,re
B='/home/t628/projects/ra2-campaign-forge/'
TSV=B+'_r281_lead/insn.tsv'; EXE=B+'ra2bench/gamemd.exe'
pe=pefile.PE(EXE); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def rb(va,n):
 r=va-BASE
 for v,sz,ptr in SECS:
  if v<=r<v+sz:
   o=ptr+r-v
   if 0<=o<len(RAW):return RAW[o:o+n]
 return None
def sha(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''):h.update(c)
 return h.hexdigest()
CHK=[]
def ck(name,ok,detail=''):
 CHK.append((name,bool(ok),detail));print(('PASS' if ok else 'FAIL'),name,detail)
# PE byte checks
for name,va,hx in [
 ('writer_cmp_7cf76c',0x7cf76c,'3df8030000'),
 ('writer_store_7cf778',0x7cf778,'a384c58700'),
 ('writer_7cf768_head',0x7cf768,'8b4424043df8030000'),
 ('writer_7d0f45_head',0x7d0f45,'558bec538b5d08565785db750e'),
 ('cmp_7cfdf5',0x7cfdf5,'3b1d908bb700'),
 ('jcc_7cfdfb',0x7cfdfb,'7512'),
 ('clear_7cfe08',0x7cfe08,'8325908bb70000'),
 ('body_7cfe1c',0x7cfe1c,'a1948bb700')]:
 got=rb(va,len(hx)//2);ck(name,got is not None and got.hex()==hx,got.hex() if got else 'UNMAPPED')
# Verdict byte chain: guarded setter A2 and new descriptor body B2
for name,va,hx in [
 ('A_guard_jbe_7cf771',0x7cf771,'7603'),
 ('A_max_cmp_7d0f9a',0x7d0f9a,'3b3584c58700'),
 ('A_max_ja_7d0fa0',0x7d0fa0,'7742'),
 ('B_field_c_7cfe9a',0x7cfe9a,'89460c'),
 ('B_field_0_7cfeb7',0x7cfeb7,'893e'),
 ('B_field_4_7cfeb9',0x7cfeb9,'897e04'),
 ('B_count_inc_7cfebc',0x7cfebc,'ff05948bb700'),
 ('B_ret_esi_7cfec8',0x7cfec8,'8bc6'),
 ('B_ret_7cfecc',0x7cfecc,'c3')]:
 got=rb(va,len(hx)//2);ck(name,got is not None and got.hex()==hx,got.hex() if got else 'UNMAPPED')

# TSV single stream: counts, references, call targets, byte cross-check of cited window
HEX=re.compile(r'0[xX]([0-9a-fA-F]+)')
def toks(ops):
 out=set()
 for h in HEX.findall(ops):
  try:out.add(int(h,16))
  except ValueError:pass
 return out
n=0; fake585=0; fake1d_calls=0; called_87c584=0; refs_87c584=0
need={}
with open(TSV,'rb') as f:
 for raw in f:
  n+=1
  p=raw.rstrip(b'\r\n').decode('utf-8','replace').split('\t')
  if len(p)<4:continue
  try:a=int(p[0],16)
  except ValueError:continue
  m,ops=p[2],p[3]
  t=toks(ops)
  if 0x87c585 in t:fake585+=1
  if 0x87c584 in t:refs_87c584+=1
  if m=='call' and ops.startswith('0x'):
   try:
    tgt=int(ops,16)
    if tgt==0x7cfe1d:fake1d_calls+=1
    if tgt==0x87c584:called_87c584+=1
   except ValueError:pass
  if 0x7cfda0<=a<0x7cff40 or 0x7cf768-0x100<=a<0x7cf768+0x100 or 0x7d0f45-0x100<=a<0x7d0f45+0x100:
   need[a]=(p[1],m,ops)
ck('tsv_rows_1392706',n==1392706,str(n))
ck('fake_87c585_zero_refs',fake585==0,str(fake585))
ck('fake_7cfe1d_zero_calls',fake1d_calls==0,str(fake1d_calls))
ck('global_87c584_referenced',refs_87c584>=2,str(refs_87c584))
ck('window_rows_present',all(a in need for a in [0x7cf768,0x7cf76c,0x7cf778,0x7d0f45,0x7cfdf5,0x7cfdfb,0x7cfe08,0x7cfe1c]),str(len(need)))
# TSV-vs-PE bytes for a deterministic sample of window rows
mis=[]
for a,(b,m,o) in sorted(need.items()):
 try:bb=bytes.fromhex(b)
 except ValueError:continue
 pe_b=rb(a,len(bb))
 if pe_b is None or pe_b!=bb:mis.append(hex(a))
ck('tsv_pe_window_bytes',not mis,'mismatch='+str(mis[:8]))
ck('sha_tsv',sha(TSV)=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',sha(TSV))
ck('sha_exe',sha(EXE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(EXE))
print('CHECKS',len(CHK),'PASS',sum(x[1] for x in CHK),'FAIL',sum(not x[1] for x in CHK))
sys.exit(0 if all(x[1] for x in CHK) else 1)
