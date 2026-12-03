#!/usr/bin/env python3
"""R297 lead independent recompute: 0x7c8d20 body + 0x7c8e17/0x7c8b3d pairing.
One-shot, TSV streaming only, no capstone detail, no gamemd.exe execution.
"""
import os,hashlib,bisect,pefile,json
ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
OUT=ROOT+'_r297/lead/lead_recompute.txt'
A=0x7c8d20; F=0x7c8b3d; TH=0x7c8e17; BR=0x7c9442; BODY=0x7c8e25
L=[]
def p(s=''): L.append(str(s)); print(s)
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
pe=pefile.PE(BIN); RAW=pe.__data__; BASE=pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
def raw(va,n):
 r=va-BASE
 for v,sz,ptr in SECS:
  if v<=r<v+sz:
   o=ptr+(r-v)
   if 0<=o<len(RAW): return RAW[o:o+n]
 return None
# one streaming TSV pass: addresses, call mapping, needed windows
need=[(A,A+0x200),(F,F+0x200),(TH,TH+0x80),(BODY,BODY+0x100),(0x5c5980,0x5c59e0),(0x5d8720,0x5d8760),(0x5d8580,0x5d85c0),(0x4015c0,0x4015e0),(0x734e80,0x734ea0)]
all_addr=set(); callers={}; operands_A=[]; raw_refs=[]
win={}
with open(TSV,encoding='utf-8',errors='replace') as f:
 for line in f:
  q=line.rstrip('\n').split('\t')
  if len(q)<3: continue
  try: a=int(q[0],16)
  except: continue
  all_addr.add(a); b=q[1]; m=q[2]; o=q[3] if len(q)>3 else ''
  if m=='call' and o.startswith('0x'):
   try: callers.setdefault(int(o,16),[]).append(a)
   except: pass
  if '7c8d20' in o.lower(): operands_A.append((a,m,o))
  if any(lo<=a<hi for lo,hi in need): win[a]=(b,m,o)
wa=sorted(win)
def rows(start,stop=None,cap=200):
 i=bisect.bisect_left(wa,start); out=[]
 while i<len(wa) and len(out)<cap:
  a=wa[i]
  if stop and a>=stop: break
  b,m,o=win[a]; out.append((a,b,m,o))
  if m=='ret' and a>start: break
  i+=1
 return out
def emit(tag,rs):
 p('--- '+tag+' ('+str(len(rs))+' instructions) ---')
 for a,b,m,o in rs: p('%08x\t%s\t%s\t%s'%(a,b,m,o))
 return rs
p('=== INPUT HASHES ===')
p('BIN sha256 '+sha(BIN)); p('TSV sha256 '+sha(TSV)); p('SYM sha256 '+sha(SYM))
p('=== CONTROLS ===')
ba=raw(A,3); bf=raw(F,3); bth=raw(TH,2)
p('POSCTRL A bytes=%s expected=558bec result=%s'%(ba.hex() if ba else 'NOMAP','PASS' if ba==bytes.fromhex('558bec') else 'FAIL'))
p('POSCTRL F in TSV=%s callers=%d result=%s'%(F in all_addr,len(callers.get(F,[])),'PASS' if F in all_addr else 'FAIL'))
p('POSCTRL TH bytes=%s expected=6a01 result=%s'%(bth.hex() if bth else 'NOMAP','PASS' if bth==bytes.fromhex('6a01') else 'FAIL'))
fake=0x7c8d21
p('NEGCTRL fake A+1 in TSV=%s callers=%d result=%s'%(fake in all_addr,len(callers.get(fake,[])),'PASS' if fake not in all_addr and not callers.get(fake) else 'FAIL'))
p('=== BODIES ===')
rA=emit('0x7c8d20',rows(A))
rF=emit('0x7c8b3d',rows(F))
rTH=emit('0x7c8e17',rows(TH))
rB=emit('0x7c8e25-window',rows(BODY,BODY+0x100,cap=180))
p('=== SETTER AND DESTRUCTOR WINDOWS ===')
for tag,lo,hi in [('0x5c5990 free call',0x5c5980,0x5c59e0),('0x5d8752 derived alloc',0x5d8720,0x5d8760),('0x5d85b6 base alloc',0x5d8580,0x5d85c0),('0x4015d2 caller',0x4015c0,0x4015e0),('0x734e93 caller',0x734e80,0x734ea0)]:
 emit(tag,rows(lo,hi,cap=120))
p('=== CALLER STATS ===')
ca=set(callers.get(A,[])); cf=set(callers.get(F,[])); cth=set(callers.get(TH,[]))
p('direct callers A=%d F=%d TH=%d'%(len(ca),len(cf),len(cth)))
p('direct overlap A/F=%d A/TH=%d F/TH=%d'%(len(ca&cf),len(ca&cth),len(cf&cth)))
p('A callers sample '+','.join(hex(x) for x in sorted(ca)[:20]))
p('F callers sample '+','.join(hex(x) for x in sorted(cf)[:20]))
p('A operand refs count=%d sample=%s'%(len(operands_A),str([(hex(a),m,o) for a,m,o in operands_A[:15]])))
# raw little-endian occurrences of 0x7c8d20 mapped to VA
needle=(A&0xffffffff).to_bytes(4,'little'); occ=[]
for i in range(len(RAW)-3):
 if RAW[i:i+4]==needle:
  r=i
  for v,sz,ptr in SECS:
   if ptr<=i<ptr+min(sz,len(RAW)-ptr) and v<=(i-ptr):
    occ.append(BASE+v+(i-ptr)); break
p('raw LE dword 0x7c8d20 occurrences=%d sample=%s'%(len(occ),','.join(hex(x) for x in occ[:20])))
p('known push sites in operand refs: 0x4015d2=%s 0x734e93=%s'%(
 any(a==0x4015d2 for a,m,o in operands_A),any(a==0x734e93 for a,m,o in operands_A)))
# symbol lookup: flat names or vfuncs for exact address
d=json.load(open(SYM))
names=[]
for k,v in d.get('classes',{}).items():
 for vf in v.get('vfuncs',[]) or []:
  if isinstance(vf,dict):
   for key,val in vf.items():
    if str(val).lower().lstrip('0x')==format(A,'x').lower() or str(val)==hex(A):
     names.append((k,key))
p('symbol name candidates for A=%s'%names[:10])
p('=== SELFCHECK ===')
addrs=[a for a,b,m,o in rA+rF+rTH+rB]+[0x4015d2,0x734e93,0x5c59a8,0x5d8752,0x5d85b6]
mis=[]
for a in addrs:
 b=raw(a,1)
 if b is None or b!=bytes.fromhex(win[a][0])[:1] if a in win else False: mis.append(a)
p('cited=%d mismatch=%d'%(len(addrs),len(mis)))
p('VERDICT_INPUTS bodyA_insns=%d bodyF_insns=%d A_callers=%d F_callers=%d overlap=%d'%(
 len(rA),len(rF),len(ca),len(cf),len(ca&cf)))
open(OUT,'w',encoding='utf-8').write('\n'.join(L)+'\n')
print('WROTE '+OUT)
