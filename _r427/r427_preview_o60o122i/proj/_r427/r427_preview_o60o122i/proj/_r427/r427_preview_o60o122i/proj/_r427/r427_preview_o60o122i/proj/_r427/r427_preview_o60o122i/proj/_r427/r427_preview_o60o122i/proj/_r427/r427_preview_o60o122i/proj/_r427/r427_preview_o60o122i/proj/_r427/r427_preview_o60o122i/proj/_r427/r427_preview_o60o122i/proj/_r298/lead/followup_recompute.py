#!/usr/bin/env python3
"""R298 lead follow-up: exact PE raw-byte checks for all '0x7c93e8' cited sites and context of critical section helpers."""
import re,hashlib,bisect
import pefile
ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'
pe=pefile.PE(BIN,fast_load=True); blob=pe.__data__; base=pe.OPTIONAL_HEADER.ImageBase
secs=[(base+s.VirtualAddress,base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
starts=[x[0] for x in secs]
def rawat(a,n):
 i=bisect.bisect_right(starts,a)-1
 if i<0:return b''
 v0,v1,p=secs[i]
 return b'' if a+n>v1 else blob[p+a-v0:p+a-v0+n]
rows=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  p=line.rstrip('\n').split('\t')
  if len(p)==4: rows.append((int(p[0],16),p[1],p[2],p[3]))
addrs=[r[0] for r in rows]
idx={a:i for i,a in enumerate(rows)}
cited_rows=0
callers=[a for a,b,m,o in rows if m=='call' and o.lower()=='0x7c93e8']
mismatch=[]
for a in callers:
 i=bisect.bisect_left([r[0] for r in rows],a)
 for j in range(i,min(len(rows),i+6)):
  ra,rb,rm,ro=rows[j]
  got=rawat(ra,len(bytes.fromhex(rb))).hex()
  if got!=rb: mismatch.append((ra,rb,got))
  if rm=='call' and ro.lower()=='0x7c93e8': cited_rows+=1
  if rm=='ret': break
print('R298 followup')
print('callers',len(callers),'unique',len(set(callers)))
print('cited_rows_checked',cited_rows,'pe_mismatch',len(mismatch))
for target in [0x7cd9f5,0x7cda56,0x7cf7bd,0x7cf7e8,0x7d06e8]:
 j=bisect.bisect_left(addrs,target)
 present=j<len(addrs) and addrs[j]==target
 print('target 0x%x present %s first8 %s' % (target,present,rawat(target,8).hex() if present else '-'))
# show exact instruction rows for the five callees within free body and bridge
for a in [0x7c93f3,0x7c9406,0x7c940d,0x7c9419,0x7c9428,0x7c944d,0x7c9461]:
 r=rows[bisect.bisect_left(addrs,a)]
 print('site %08x %s %s %s pe %s' % (r[0],r[1],r[2],r[3],rawat(r[0],len(bytes.fromhex(r[1]))).hex()))
print('NEG fake_7c93e9_callers',sum(1 for a,b,m,o in rows if m=='call' and o.lower()=='0x7c93e9'))
print('FOLLOWUP_DONE')
