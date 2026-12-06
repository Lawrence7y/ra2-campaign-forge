#!/usr/bin/env python3
"""R298 lead rule-D recompute of auditor V5/V7/V8 using an independent boundary-correct window."""
import re, hashlib, bisect
from collections import Counter, defaultdict
ROOT='/home/t628/projects/ra2-campaign-forge/'
TSV=ROOT+'_r281_lead/insn.tsv'; BIN=ROOT+'ra2bench/gamemd.exe'
rows=[]; calls=defaultdict(list); addrs=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  p=line.rstrip('\n').split('\t')
  if len(p)!=4: continue
  a=int(p[0],16); n=len(p[1])//2
  rows.append((a,n,p[1],p[2],p[3])); addrs.append(a)
  if p[2]=='call' and re.fullmatch(r'0x[0-9a-f]+',p[3]): calls[int(p[3],16)].append(a)
idx={a:i for i,a in enumerate(addrs)}
# strict contiguous, stop at ret/jmp, no gap, <=16 rows
def win(site,maxn=16):
 i=idx[site]; out=[]
 while i>=0 and len(out)<maxn:
  r=rows[i]
  if r[3] in ('ret','jmp'): break
  if out and r[0]+r[1]!=out[0][0]: break
  out.insert(0,r); i-=1
 return out
REG={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}; STK={'esp','ebp'}
NOWRITE={'push','cmp','test','nop','leave','ret','cld','std','int3','bt','movzx','movsx'}
ARITH={'add','sub','and','or','xor','shl','shr','sar','imul','inc','dec','neg','not'}
def mem(inner):
 inner=inner.strip()
 if re.fullmatch(r'0x[0-9a-f]+',inner): return ('global_memory',inner)
 regs=re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b',inner)
 if not regs: return ('other',inner)
 return ('stack_parameter',inner) if regs[0] in STK else ('this_field',inner)
def trace(w,pi,reg,depth=0):
 if depth>6: return ('unknown','depth')
 seen={reg}; j=pi-1
 while j>=0:
  a,n,b,m,o=w[j]
  if m=='call':
   if reg in ('eax','ecx','edx'): return ('register_or_call','call@%x'%a)
   j-=1; continue
  parts=[x.strip() for x in o.split(',',1)]
  dst=parts[0]; rhs=parts[1] if len(parts)>1 else ''
  if m in NOWRITE or m.startswith('j'):
   j-=1; continue
  if dst!=reg:
   j-=1; continue
  if m=='mov':
   if re.fullmatch(r'0x[0-9a-f]+|-?\d+',rhs): return ('exact_immediate',rhs)
   if '[' in rhs: return mem(re.search(r'\[([^\]]+)\]',rhs).group(1))
   if rhs in REG:
    if rhs in seen: return ('unknown','cycle')
    seen.add(rhs); reg=rhs; j-=1; continue
   return ('other','mov '+rhs)
  if m=='lea':
   rhs2=re.search(r'\[([^\]]+)\]',rhs)
   if rhs2:
    inner=rhs2.group(1).strip()
    if re.fullmatch(r'0x[0-9a-f]+',inner): return ('global_memory',inner)
    return ('register_derived','lea '+inner)
   return ('register_derived','lea')
  if m=='pop': return ('stack_parameter','pop')
  if m in ARITH: return ('register_derived',m+' '+o)
  return ('unknown',m)
 j-=1
 return ('unknown','no-writer')
def classify(w):
 if not w: return ('unknown','empty')
 pi=max([i for i,r in enumerate(w) if r[3]=='push'] or [-1])
 if pi<0: return ('unknown','no-push')
 o=w[pi][4].strip()
 if re.fullmatch(r'0x[0-9a-f]+|-?\d+',o): return ('exact_immediate',o)
 if '[' in o: return mem(re.search(r'\[([^\]]+)\]',o).group(1))
 if o in REG: return trace(w,pi,o)
 return ('other',o)
hist=Counter(); imms=Counter(); globs=Counter(); diffs=[]
sites=sorted(set(calls[0x7c8e17]))
for site in sites:
 w=win(site)
 k,d=classify(w); hist[k]+=1
 if k=='exact_immediate': imms[d]+=1
 if k=='global_memory': globs[d]+=1
 if len(w)<16: diffs.append((hex(site),len(w),k,d))
print('R298 lead boundary-correct recompute')
print('sites',len(sites))
print('hist',dict(hist),'sum',sum(hist.values()))
print('distinct_immediates',len(imms))
print('top10',imms.most_common(10))
print('globals',globs.most_common())
print('short_windows',len(diffs),diffs[:20])
# V5 bridge independent exact row count until ret
i=idx[0x7c9442]; br=[]
while i<len(rows):
 r=rows[i]; br.append(r)
 if r[3]=='ret': break
 i+=1
print('bridge_instructions',len(br),'first_ret',hex(br[-1][0]),'direct_targets',[hex(int(x[4],16)) for x in br if x[3]=='call' and x[4].startswith('0x')])
print('LEAD_AUDIT_RECOMPUTE_DONE')
