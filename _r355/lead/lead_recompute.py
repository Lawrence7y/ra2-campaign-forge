#!/usr/bin/env python3
# R355 lead recompute: independent verification of card A and card B claims
import hashlib, struct, pefile
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
PE=ROOT/'ra2bench/gamemd.exe'; TSV=ROOT/'_r281_lead/insn.tsv'
A=ROOT/'_r355/cardA/result.txt'; B=ROOT/'_r355/cardB/result.txt'
EXPECT_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
results=[]
def chk(name, cond, detail=''):
 results.append((name, bool(cond), detail)); print('CHECK',name,'PASS' if cond else 'FAIL',detail)
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
peb=PE.read_bytes(); chk('PE_HASH',sha(PE)==EXPECT_PE,sha(PE))
chk('TSV_HASH',sha(TSV)==EXPECT_TSV,sha(TSV))
pe=pefile.PE(str(PE)); ib=pe.OPTIONAL_HEADER.ImageBase
text=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
chk('IMAGE_BASE',ib==0x400000,hex(ib))
def va2off(va):
 r=va-ib
 for s in pe.sections:
  if s.VirtualAddress<=r<s.VirtualAddress+s.Misc_VirtualSize: return r-s.VirtualAddress+s.PointerToRawData
 raise ValueError(hex(va))
def inexec(v):
 r=v-ib
 return any(s.VirtualAddress<=r<s.VirtualAddress+s.Misc_VirtualSize and (s.Characteristics & 0x20000000) for s in pe.sections)
at=A.read_text(); bt=B.read_text()
chk('A_NO_CR_BT',b'\r' not in A.read_bytes() and b'`' not in A.read_bytes())
chk('B_NO_CR_BT',b'\r' not in B.read_bytes() and b'`' not in B.read_bytes())
# true PE values at flagged addresses
flags=[0x7ca1e8,0x7ca1f0,0x7ca1fc,0x7ca210]
truth={}
for a in flags:
 o=va2off(a); b4=peb[o:o+4]; b8=peb[o:o+8]
 v4=struct.unpack('<I',b4)[0]; v8=struct.unpack('<Q',b8)[0]
 truth[a]=(b4.hex(),v4,b8.hex(),v8)
 chk('A_TRUE_4B_'+hex(a), f'{v4:#x}' in at and f'{v4}'.encode() in A.read_bytes() or f'{v4:#x}' in at, f'value4={v4:#x} raw4={b4.hex()}')
 chk('A_TRUE_8B_'+hex(a), f'{v8:#x}' in at, f'value8={v8:#x}')
 chk('A_NOT_INEXEC_'+hex(a), not inexec(v4) and not inexec(v8))
chk('A_REJECT_BAD_2B', '0x68a' in at or '0x68a' in at.lower(), 'R354 bad value appears as rejected claim')
chk('A_VERDICT_H2', 'VERDICT H2' in at)
chk('A_CONTROLS', 'CONTROL' in at.upper() and ('PASS' in at or 'FAIL' in at))
# card B site facts
sites=[0x4a4798,0x52bbee,0x52bc60,0x52bd08]
tsv_rows={}
with TSV.open() as f:
 for line in f: tsv_rows[int(line.split('\t',1)[0],16)]=line.rstrip('\n')
for s in sites:
 o=va2off(s); rb=peb[o:o+5]; chk('B_SITE_PE_TSV_'+hex(s), rb.hex().startswith(tsv_rows[s].split('\t')[1].lower()), f'pe={rb.hex()} tsv={tsv_rows[s].split(chr(9))[1]}')
 chk('B_SITE_IN_RESULT_'+hex(s), hex(s) in bt or f'{s:08x}' in bt)
chk('B_VERDICT_H2','VERDICT H2' in bt)
chk('B_TWO_REGIONS','DISTINCT_ENCLOSING_REGIONS 2' in bt)
chk('B_TWO_SHAPES','DISTINCT_POST_CALL_SHAPES 2' in bt)
chk('B_CONTROLS','CONTROL' in bt.upper())
# independent region and shape recompute from TSV windows
addrs=sorted(tsv_rows)
import bisect
for s in sites:
 i=bisect.bisect_left(addrs,s)
 rets=[x for x in addrs[:i] if tsv_rows[x].split('\t')[2]=='ret']
 st=rets[-1] if rets else 0
 rets2=[x for x in addrs[i+1:] if tsv_rows[x].split('\t')[2]=='ret']
 en=rets2[0] if rets2 else addrs[-1]
 chk('B_ENCLOSURE_'+hex(s), (hex(st) in bt or f'{st:08x}' in bt) and (hex(en) in bt or f'{en:08x}' in bt), f'region={st:#x}-{en:#x}')
npass=sum(1 for _,p,_ in results if p); ntot=len(results)
print('LEAD_RECOMPUTE',npass,'PASS',ntot-npass,'FAIL','TOTAL',ntot)
print('LEAD_VERDICT','CONFIRM' if npass==ntot else 'REJECT')
