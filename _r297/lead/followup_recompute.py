#!/usr/bin/env python3
import os,hashlib,bisect,pefile
ROOT='/home/t628/projects/ra2-campaign-forge/'
TSV=ROOT+'_r281_lead/insn.tsv'; BIN=ROOT+'ra2bench/gamemd.exe'
OUT=ROOT+'_r297/lead/followup_recompute.txt'
F=0x7c8b3d; TH=0x7c8e17; A=0x7c8d20
L=[]
def p(s=''): L.append(str(s)); print(s)
pe=pefile.PE(BIN); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def raw(va,n):
 r=va-BASE
 for v,sz,ptr in SECS:
  if v<=r<v+sz:
   o=ptr+r-v
   if 0<=o<len(RAW): return RAW[o:o+n]
 return None
need=[(0x5c5990,0x5c59e0),(0x5d8730,0x5d87b0),(0x5d8590,0x5d8610),(0x7c8e55,0x7c8eb0),(F,F+0x20),(A,A+0x5)]
win={}; callers={}; all_addr=set()
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  q=line.rstrip('\n').split('\t')
  if len(q)<3: continue
  a=int(q[0],16); all_addr.add(a); b=q[1]; m=q[2]; o=q[3] if len(q)>3 else ''
  if m=='call' and o.startswith('0x'):
   try: callers.setdefault(int(o,16),[]).append(a)
   except: pass
  if any(lo<=a<hi for lo,hi in need): win[a]=(b,m,o)
wa=sorted(win)
def emit(tag,lo,hi,cap=120):
 rs=[(a,*win[a]) for a in wa if lo<=a<hi][:cap]
 p('--- '+tag+' ('+str(len(rs))+') ---')
 for a,b,m,o in rs: p('%08x\t%s\t%s\t%s'%(a,b,m,o))
 return rs
p('=== TARGETED WINDOWS ===')
emit('0x5c5990 full function',0x5c5990,0x5c59e0)
emit('0x5d8730 setter',0x5d8730,0x5d87b0)
emit('0x5d8590 setter',0x5d8590,0x5d8610)
emit('0x7c8e55..0x7c8eb0 indirect calls',0x7c8e55,0x7c8eb0)
p('=== CORRECTED CONTROLS ===')
fake=0x7c8d21
p('NEGCTRL A+1: raw=%s TSV_row=%s call_target=%s verdict=%s'%(
 raw(fake,1).hex() if raw(fake,1) else 'NOMAP',fake in all_addr,fake in callers,
 'PASS' if fake not in callers else 'FAIL'))
for addr,tag in [(0x5c5990,'free callee'),(0x5d8730,'derived setter'),(0x5d8590,'base setter')]:
 p('POSCTRL %s TSV_row=%s'%(tag,addr in all_addr))
free_sites=[a for a in callers.get(F,[]) if 0x5c5990<=a<0x5c59e0]
alloc_sites=[a for a in callers.get(TH,[]) if 0x5d8730<=a<0x5d87b0 or 0x5d8590<=a<0x5d8610]
p('POSCTRL free call in 0x5c5990=%s; alloc calls in setters=%s'%(
 [hex(a) for a in free_sites],[hex(a) for a in alloc_sites]))
p('=== SELFCHECK ===')
addrs=[a for a in win if any(lo<=a<hi for lo,hi in need)][:200]
mis=[]
for a in addrs:
 b=raw(a,1)
 if b is None or b!=bytes.fromhex(win[a][0])[:1]: mis.append(a)
p('cited=%d mismatch=%d'%(len(addrs),len(mis)))
open(OUT,'w',encoding='utf-8').write('\n'.join(L)+'\n')
