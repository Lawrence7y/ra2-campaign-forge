# R293AL main-session independent recalculation (read-only).
import struct, hashlib, sys, bisect, collections
from pathlib import Path
import pefile
ROOT=Path(__file__).resolve().parents[2]
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); IB=pe.OPTIONAL_HEADER.ImageBase
def r(va):
 for s in pe.sections:
  b=IB+s.VirtualAddress
  if b<=va<b+max(s.SizeOfRawData,s.Misc_VirtualSize): return s.PointerToRawData+va-b
rows=[]
for line in (ROOT/'_r281_lead/insn.tsv').open():
 p=line.rstrip('\n').split('\t')
 if len(p)>=4: rows.append((int(p[0],16),bytes.fromhex(p[1]),p[2],p[3]))
zero={0x6d0a20,0x4f45b0,0x5bdab0,0x565aa0,0x565bc0,0x693060}
P=F=0
def chk(n,g,e):
 global P,F
 if g==e: P+=1; print('PASS',n,repr(g)[:220])
 else: F+=1; print('FAIL',n,'got',repr(g)[:220],'exp',repr(e)[:220])
chk('exe_sha',hashlib.sha256(raw).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha',hashlib.sha256((ROOT/'_r281_lead/insn.tsv').read_bytes()).hexdigest(),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv_lines',len(rows),1392706)
tab=struct.unpack('<32I',raw[r(0x7e195c):r(0x7e195c)+128])
chk('base_targets',[hex(tab[i]) for i in (18,19,23,24,26,28)],['0x6d0a20','0x4f45b0','0x5bdab0','0x565aa0','0x565bc0','0x693060'])
occ=collections.Counter()
for p in range(0,len(raw)-3,4):
 v=struct.unpack_from('<I',raw,p)[0]
 if v in zero: occ[v]+=1
chk('aligned_occ',{hex(k):occ[k] for k in sorted(occ)},{'0x6d0a20':3,'0x4f45b0':9,'0x5bdab0':1,'0x565aa0':8,'0x565bc0':8,'0x693060':2})
for off in (1,2,3):
 chk(f'unaligned_off{off}_zero',sum(1 for p in range(off,len(raw)-3,4) if struct.unpack_from('<I',raw,p)[0] in zero),0)
fam={0x7edff4:[(0,0x6d0a20),(1,0x4f45b0),(6,0x565aa0)],0x7f10d4:[(0,0x6d0a20),(1,0x4f45b0),(6,0x565aa0),(10,0x693060)]}
for base,slots in fam.items():
 d=struct.unpack('<32I',raw[r(base):r(base)+128]); chk('family_'+hex(base),[(i,d[i]) for i,_ in slots],slots)
w=collections.Counter(); op=collections.Counter(); famaddrs=[0x7e195c,0x7edff4,0x7f10d4]
for a,bs,mn,ops in rows:
 if len(bs)>=6 and bs[0]==0xc7 and (bs[1]&0x38)==0x05:
  dst=struct.unpack('<I',bs[2:6])[0]
  if dst in famaddrs: w[hex(dst)]+=1
 for t in famaddrs:
  if f'{t:x}' in ops.lower(): op[hex(t)]+=1
chk('family_c705_write',dict(w),{})
chk('family_oprefs',dict(op),{'0x7e195c':4})
rets=sorted(a for a,bs,mn,ops in rows if mn.startswith('ret'))
n=collections.defaultdict(lambda:{'f7':0,'b8':0})
for a,bs,mn,ops in rows:
 if len(bs)==5 and bs[0]==0xb9:
  imm=struct.unpack('<I',bs[1:5])[0]
  if imm in (0x87f7e8,0x87e8b8):
   b=rets[bisect.bisect_right(rets,a)-1]; n[b]['f7' if imm==0x87f7e8 else 'b8']+=1
ov=sorted(b for b,v in n.items() if v['f7'] and v['b8'])
chk('ret_overlap',[hex(x) for x in ov],['0x4d399c','0x4d42eb','0x4d485d','0x4d5abb','0x4dc8b4','0x504aec','0x5222c2','0x64cd97','0x685116','0x74608c'])
chk('ecx_counts',(sum(v['f7'] for v in n.values()),sum(v['b8'] for v in n.values())),(3691,28))
print('TOTAL',P,'PASS',F,'FAIL')
sys.exit(1 if F else 0)
