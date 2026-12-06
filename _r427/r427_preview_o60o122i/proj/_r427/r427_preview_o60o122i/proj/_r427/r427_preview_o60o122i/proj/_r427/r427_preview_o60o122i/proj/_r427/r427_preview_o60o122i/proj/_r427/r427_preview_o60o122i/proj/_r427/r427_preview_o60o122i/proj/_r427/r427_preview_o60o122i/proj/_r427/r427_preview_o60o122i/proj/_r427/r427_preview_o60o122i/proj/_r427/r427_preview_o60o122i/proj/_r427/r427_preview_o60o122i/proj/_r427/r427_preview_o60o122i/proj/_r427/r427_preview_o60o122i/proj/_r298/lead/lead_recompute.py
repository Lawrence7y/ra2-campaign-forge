#!/usr/bin/env python3
"""R298 lead one-shot recompute. Static TSV streaming + PE cited-byte checks."""
import os, re, hashlib, bisect, sys
from collections import Counter
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
OUT=ROOT+'_r298/lead/lead_recompute.txt'
L=[]
def ap(s=''): L.append(str(s)); print(s)

def sha(path):
 h=hashlib.sha256()
 with open(path,'rb') as f:
  for c in iter(lambda:f.read(1<<20),b''): h.update(c)
 return h.hexdigest()

pe=pefile.PE(BIN,fast_load=True); blob=pe.__data__; base=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
 v0=base+s.VirtualAddress; v1=v0+max(s.Misc_VirtualSize,s.SizeOfRawData)
 secs.append((v0,v1,s.PointerToRawData))
starts=[x[0] for x in secs]
def rawat(a,n):
 i=bisect.bisect_right(starts,a)-1
 if i<0: return b''
 v0,v1,p=secs[i]
 if a+n>v1: return b''
 return blob[p+a-v0:p+a-v0+n]

rows=[]; addrs=[]; from collections import defaultdict
calls=defaultdict(list)
push_cb=[]
with open(TSV,encoding='utf-8',errors='replace') as f:
 for ln,line in enumerate(f,1):
  p=line.rstrip('\n').split('\t')
  if len(p)!=4: continue
  a=int(p[0],16); rows.append((a,p[1],p[2],p[3])); addrs.append(a)
  if p[2]=='call' and re.fullmatch(r'0x[0-9a-fA-F]+',p[3]): calls[int(p[3],16)].append(a)
  if p[2]=='push' and p[3].lower()=='0x7c8d20': push_cb.append(a)

def idx(a): return bisect.bisect_left(addrs,a)
def body(start,maxn=200):
 i=idx(start); out=[]
 if i>=len(rows) or rows[i][0]!=start: return out
 while i<len(rows) and len(out)<maxn:
  out.append(rows[i])
  if rows[i][2]=='ret': break
  i+=1
 return out

ap('R298 lead recompute')
ap('sha binary %s' % sha(BIN)); ap('sha tsv %s' % sha(TSV))
ap('rows %d unique %d sorted %s' % (len(rows),len(set(addrs)),addrs==sorted(addrs)))
ap('')
ap('V2/V3 free body 0x7c93e8')
fb=body(0x7c93e8)
for a,b,m,o in fb: ap('%08x %-10s %-6s %s' % (a,b,m,o))
ap('linear_instructions %d last_ret %s bytes %d' % (len(fb),hex(fb[-1][0]) if fb else None,sum(len(bytes.fromhex(x[1])) for x in fb)))
ap('stub_bytes %s target_calls %s' % (rawat(0x7c8b3d,10).hex(), [hex(x) for x in calls[0x7c8b3d][:5]]))
# second exit and indirect call: rows between first ret and second ret
i=idx(fb[-1][0])+1; tail=[]
while i<len(rows) and len(tail)<30:
 tail.append(rows[i])
 if rows[i][2]=='ret': break
 i+=1
for a,b,m,o in tail: ap('TAIL %08x %-10s %-6s %s' % (a,b,m,o))
ap('tail_second_ret %s indirect_calls %s' % (hex(tail[-1][0]) if tail else None,[hex(a) for a,b,m,o in tail if m=='call' and o.startswith('dword')]))
ap('')
ap('V4 caller counts')
for target in [0x7c93e8,0x7c93e9,0x7c8b3d,0x7c8b41,0x7c8e17,0x7c8e18,0x7c8e25,0x7c8d20,0x7c9442]:
 ap('target 0x%x callers %d unique %d' % (target,len(calls[target]),len(set(calls[target]))))
ap('stub_call_0x7c8b41_in_free_callers %s' % (0x7c8b41 in set(calls[0x7c93e8])))
ap('body_e25_direct_callers %s' % [hex(a) for a in calls[0x7c8e25]])
ap('push_0x7c8d20_sites %s' % [hex(a) for a in push_cb])
ap('')
ap('V5 bridge 0x7c9442')
bb=body(0x7c9442)
for a,b,m,o in bb: ap('%08x %-10s %-6s %s' % (a,b,m,o))
ap('bridge_instructions %d direct_targets %s' % (len(bb), sorted({int(o,16) for a,b,m,o in bb if m=='call' and o.startswith('0x')})))
db=body(0x7c946e)
ap('0x7c946e_instructions %d direct_targets %s' % (len(db), sorted({int(o,16) for a,b,m,o in db if m=='call' and o.startswith('0x')})))
ap('')
ap('V6/V9 e17 windows')
setters=[0x5d85b6,0x5d8704,0x5d8752]
ap('setter_hits %s' % {hex(s):calls[0x7c8e17].count(s) for s in setters})
cb_in_win=[]
for site in calls[0x7c8e17]:
 i=idx(site); win=rows[max(0,i-16):i]
 if any(m=='push' and o.lower()=='0x7c8d20' for a,b,m,o in win): cb_in_win.append(site)
ap('e17_sites_with_push_cb %d %s' % (len(cb_in_win),[hex(a) for a in cb_in_win[:10]]))
# e25 region vs e17 sites
for site in calls[0x7c8e25]:
 i=idx(site); near=[rows[j] for j in range(max(0,i-12),i)]
 ap('e25_site 0x%x pushes %s e17_near %s' % (site,[r[3] for r in near if r[2]=='push'],[hex(x) for x in calls[0x7c8e17] if site-19<=x<=site+19]))
ap('')
ap('V7/B histogram recompute using card-equivalent classifier')
REG32={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
def parse_mem(op):
 m=re.search(r'\[([^\]]+)\]',op)
 if not m: return ('other',None)
 inner=m.group(1).strip()
 g=re.fullmatch(r'0x([0-9a-f]+)',inner)
 if g: return ('global_memory','0x'+g.group(1))
 regs=re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b',inner)
 if regs: return ('stack_parameter',None) if regs[0] in ('esp','ebp') else ('this_field',regs[0]+': '+inner)
 return ('other',inner)
def classify_card(win):
 if not win: return ('unknown',[],[])
 pi=max([i for i,x in enumerate(win) if x[2]=='push'] or [-1])
 if pi<0: return ('unknown',[],[])
 op=win[pi][3].strip(); im=[]; gl=[]
 def nim(v):
  z='0x'+format(v,'x'); im.append(z); return z
 def ngl(v):
  z=v if v.startswith('0x') else '0x'+format(v,'x'); gl.append(z); return z
 m=re.fullmatch(r'(?:0x([0-9a-fA-F]+)|([0-9]+))',op)
 if m:
  v=int(m.group(1),16) if m.group(1) else int(m.group(2)); return ('exact_immediate',im+[nim(v)],gl)
 if '[' in op and 'ptr' in op:
  k,d=parse_mem(op)
  if k=='global_memory': return (k,im,gl+[ngl(d)])
  return (k,im,gl)
 if op in REG32:
  cur=op; j=pi-1; seen=set()
  while j>=0:
   a,b,mn,ops=win[j]; mo=re.match(r'(?:mov|lea|add|sub|and|or|xor|shl|shr|sar|imul|inc|dec|neg|not|pop)\s+([a-z]{3}),',mn+' '+ops)
   dst=mo.group(1) if mo else None
   if mo and dst==cur:
    if mn=='mov':
     rhs=ops.split(',',1)[1].strip() if ',' in ops else ''
     mi=re.fullmatch(r'(?:0x([0-9a-fA-F]+)|([0-9]+))',rhs)
     if mi:
      v=int(mi.group(1),16) if mi.group(1) else int(mi.group(2)); return ('exact_immediate',im+[nim(v)],gl)
     if '[' in rhs and 'ptr' in rhs:
      k,d=parse_mem(rhs)
      if k=='global_memory': return (k,im,gl+[ngl(d)])
      return (k,im,gl)
     if rhs in REG32 and rhs not in seen:
      seen.add(rhs); cur=rhs; j-=1; continue
     return ('unknown',im,gl)
    if mn=='lea':
     rhs=ops.split(',',1)[1] if ',' in ops else ''
     g=re.search(r'\[\s*(0x[0-9a-fA-F]+)\s*\]',rhs)
     if g: return ('global_memory',im,gl+[ngl(g.group(1).lower())])
     return ('register_derived',im,gl)
    if mn=='pop': return ('stack_parameter',im,gl)
    if mn in {'add','sub','and','or','xor','shl','shr','sar','imul','inc','dec','neg','not'}: return ('register_derived',im,gl)
   if mn=='call' and cur=='eax': return ('register_or_call',im,gl)
   j-=1
  return ('unknown',im,gl)
 return ('other',im,gl)
hist=Counter(); imms=Counter(); globs=Counter()
for site in calls[0x7c8e17]:
 i=idx(site); w=rows[max(0,i-16):i]
 cls,ii,gg=classify_card(w); hist[cls]+=1
 for x in ii: imms[x]+=1
 for x in gg: globs[x]+=1
ap('histogram %s sum %d' % (dict(hist),sum(hist.values())))
ap('distinct_immediates %d top %s' % (len(imms),imms.most_common(10)))
ap('distinct_globals %d %s' % (len(globs),globs.most_common()))
ap('')
cited=[]
for a,b,m,o in fb+tail+bb: cited.append(a)
for a in calls[0x7c93e8]: cited.append(a)
for a in calls[0x7c8e17]: cited.append(a)
for a in calls[0x7c8e25]: cited.append(a)
for s in setters: cited.append(s)
for a in push_cb+[0x7c8b3d,0x7c93e8,0x7c9442,0x7c946e,0x7c946e,0x7cd9f5,0x7cf7bd,0x7cf7e8,0x7cda56,0x7d06e8,0x7c9428]: cited.append(a)
mis=[]
for a in cited:
 exp=next((x[1] for x in rows if x[0]==a),None)
 if exp is None: continue
 got=rawat(a,len(bytes.fromhex(exp))).hex()
 if got!=exp: mis.append((a,exp,got))
ap('cited_addresses %d pe_mismatch %d' % (len(set(cited)),len(mis)))
ap('CONTROL stub %s pos_e17 %s neg_7c8e18 %s neg_7c93e9 %s' % (rawat(0x7c8b3d,10).hex()=='ff742404e8a208000059',len(calls[0x7c8e17])==2832,len(calls[0x7c8e18])==0,len(calls[0x7c93e9])==0))
ap('LEAD_RECOMPUTE_DONE')
open(OUT,'w',encoding='utf-8').write('\n'.join(L)+'\n')
