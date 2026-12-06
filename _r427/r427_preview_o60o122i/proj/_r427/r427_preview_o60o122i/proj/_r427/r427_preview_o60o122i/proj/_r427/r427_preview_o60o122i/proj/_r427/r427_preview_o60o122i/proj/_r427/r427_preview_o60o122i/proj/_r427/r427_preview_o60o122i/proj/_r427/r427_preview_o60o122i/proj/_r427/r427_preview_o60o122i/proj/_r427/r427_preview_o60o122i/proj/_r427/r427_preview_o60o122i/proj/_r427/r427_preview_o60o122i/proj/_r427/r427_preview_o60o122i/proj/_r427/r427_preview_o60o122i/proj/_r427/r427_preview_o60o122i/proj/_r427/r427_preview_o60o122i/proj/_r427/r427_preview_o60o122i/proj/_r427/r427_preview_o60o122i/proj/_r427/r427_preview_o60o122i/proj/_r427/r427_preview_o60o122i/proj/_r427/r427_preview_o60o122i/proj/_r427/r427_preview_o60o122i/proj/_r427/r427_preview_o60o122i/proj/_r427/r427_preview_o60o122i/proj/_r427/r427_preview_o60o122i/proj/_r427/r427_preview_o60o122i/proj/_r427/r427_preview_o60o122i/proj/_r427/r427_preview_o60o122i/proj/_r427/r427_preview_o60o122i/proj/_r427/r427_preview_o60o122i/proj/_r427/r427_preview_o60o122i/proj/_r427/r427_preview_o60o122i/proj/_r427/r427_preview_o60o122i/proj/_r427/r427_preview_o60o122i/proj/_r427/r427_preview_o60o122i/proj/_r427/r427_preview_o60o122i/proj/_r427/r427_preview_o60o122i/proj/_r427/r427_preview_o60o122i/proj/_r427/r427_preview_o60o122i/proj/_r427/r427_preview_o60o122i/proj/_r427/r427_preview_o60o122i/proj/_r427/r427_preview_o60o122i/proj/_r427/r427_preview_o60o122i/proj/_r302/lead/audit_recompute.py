#!/usr/bin/env python3
# R302 rule-D lead recompute of audit findings. One PE mapping, no TSV rescan needed.
import hashlib,pefile,re
B='/home/t628/projects/ra2-campaign-forge/'
def sha(p):return hashlib.sha256(open(B+p,'rb').read()).hexdigest()
pe=pefile.PE(B+'ra2bench/gamemd.exe');raw=pe.__data__;base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def rb(va,n):
 r=va-base
 for v,sz,ptr in secs:
  if v<=r<v+sz:
   o=ptr+r-v;return raw[o:o+n]
CHK=[]
def ck(n,ok,d=''):
 CHK.append(bool(ok));print('PASS' if ok else 'FAIL',n,d)
rbsha=sha('_r302/cardB/result.txt')
decl=re.search(r'output_report=([0-9a-f]{64})',open(B+'_r302/cardB/result.txt').read()).group(1)
ck('B4_printed_hash_is_pre_substitution_placeholder',decl!=rbsha,'declared='+decl+' final='+rbsha)
ck('B4_final_report_hash_stable',rbsha=='4b251bedf6afb99b508e4005c68147244ed0c2e8f2c19fb0a8c93ff3260b255e',rbsha)
at=open(B+'_r302/cardA/result.txt').read()
ck('A4_cardA_has_no_declared_report_hash',not re.search(r'output_report\s*=\s*[0-9a-f]{64}',at,re.I),'')
ck('B5_audit_BROKEN_label_confirmed',rb(0x7cfe7e,3).hex()=='3bc789','actual_7cfe7e='+rb(0x7cfe7e,3).hex())
ck('B5_store_894610_actual_address_7cfe80',rb(0x7cfe80,3).hex()=='894610','actual='+rb(0x7cfe80,3).hex())
for n,va,hx in [('tail_jcc',0x7cfdfb,'7512'),('first_ret',0x7cfe1b,'c3'),('field_c',0x7cfe9a,'89460c'),('field_0',0x7cfeb7,'893e'),('field_4',0x7cfeb9,'897e04'),('inc',0x7cfebc,'ff05948bb700')]:
 g=rb(va,len(hx)//2).hex();ck(n,g==hx,g)
print('AUDIT RECOMPUTE',sum(CHK),'/',len(CHK),'PASS')
