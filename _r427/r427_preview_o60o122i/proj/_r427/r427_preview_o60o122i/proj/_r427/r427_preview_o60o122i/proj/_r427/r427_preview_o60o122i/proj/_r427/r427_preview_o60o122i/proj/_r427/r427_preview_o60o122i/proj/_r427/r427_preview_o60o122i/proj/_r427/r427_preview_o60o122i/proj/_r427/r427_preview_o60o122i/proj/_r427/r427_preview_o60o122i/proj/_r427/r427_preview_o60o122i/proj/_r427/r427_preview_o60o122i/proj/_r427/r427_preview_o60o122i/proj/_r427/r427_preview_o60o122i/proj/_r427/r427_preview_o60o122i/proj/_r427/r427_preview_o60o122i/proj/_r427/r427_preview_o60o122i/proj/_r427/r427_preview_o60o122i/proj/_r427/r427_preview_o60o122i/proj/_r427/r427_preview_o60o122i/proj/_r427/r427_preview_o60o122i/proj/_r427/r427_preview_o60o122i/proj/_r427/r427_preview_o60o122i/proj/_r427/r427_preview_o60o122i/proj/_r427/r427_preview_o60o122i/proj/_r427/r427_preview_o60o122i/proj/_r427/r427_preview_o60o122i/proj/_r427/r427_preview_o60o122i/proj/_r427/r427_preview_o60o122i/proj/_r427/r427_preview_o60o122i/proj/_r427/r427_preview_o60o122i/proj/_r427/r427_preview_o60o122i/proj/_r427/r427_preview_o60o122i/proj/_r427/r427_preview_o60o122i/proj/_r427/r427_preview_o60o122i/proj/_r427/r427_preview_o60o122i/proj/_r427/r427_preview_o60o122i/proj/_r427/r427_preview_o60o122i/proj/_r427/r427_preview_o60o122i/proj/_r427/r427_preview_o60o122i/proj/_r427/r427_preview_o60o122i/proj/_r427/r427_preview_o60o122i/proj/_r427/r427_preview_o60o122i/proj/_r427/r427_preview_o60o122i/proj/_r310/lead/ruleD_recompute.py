#!/usr/bin/env python3
# R310 lead rule-D recomputation: one streaming TSV pass + bounded PE reads.
from pathlib import Path
import hashlib, re
import pefile
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
TSV=ROOT/'_r281_lead/insn.tsv'; EXE=ROOT/'ra2bench/gamemd.exe'; SYM=ROOT/'out/reverse/symbols.json'
EXP={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e','exe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
for k,p in [('tsv',TSV),('exe',EXE),('sym',SYM)]:
 h=hashlib.sha256(p.read_bytes()).hexdigest(); print('HASH',k,h,'PASS' if h==EXP[k] else 'FAIL')
rows=[]
for line in TSV.open('r',encoding='utf-8',errors='replace'):
 f=line.rstrip('\n').split('\t')
 if len(f)>=4 and re.fullmatch(r'[0-9a-f]+',f[0]): rows.append(f)
print('ROWS',len(rows))
by={int(f[0],16):f for f in rows}
def xrefs(t):
 return sorted(int(f[0],16) for f in rows if len(f)>=4 and f[2]=='call' and f[3]==t)
for t in ['0x7cd960','0x7cd989','0x7d1386','0x7d13da','0x7d13f8','0x7d140b','0x7d1387','0x7d1472']:
 xs=xrefs(t); print('XREF',t,len(xs),[hex(a) for a in xs])
def body(lo,hi): return [(a,by[a][2],by[a][3]) for a in sorted(k for k in by if lo<=k<=hi)]
for name,lo,hi in [('WRAP_A',0x7d1386,0x7d13d9),('WRAP_B',0x7d13da,0x7d13f7),('INIT2',0x7d13f8,0x7d140a)]:
 b=body(lo,hi); print('BODY',name,'rows',len(b))
 for a,m,o in b: print(f'  {a:08x} {m} {o}')
for tok in ['87c7a8','b78238','b78268','b78280','b78250','87cb20']:
 hits=[(int(f[0],16),f[2],f[3]) for f in rows if len(f)>=4 and tok in f[3].lower()]
 print('TOKEN',tok,len(hits),[(hex(a),m,o) for a,m,o in hits])
pe=pefile.PE(str(EXE),fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
def bytes_at(va,n=16):
 rva=va-base; sec=pe.get_section_by_rva(rva); off=sec.PointerToRawData+rva-sec.VirtualAddress
 with EXE.open('rb') as fh: fh.seek(off); return off,fh.read(n)
for va in [0x7cd87a,0x7d1386,0x7d13da,0x7d13fc,0x7d1403,0x7d4888,0x87c2ac,0x87c2cc,0x87c2dc,0x87c2ec,0x87cb20]:
 off,b=bytes_at(va); print('PE',hex(va),hex(off),b.hex())
print('POS_Q1', 'PASS' if (0x7cd87a in xrefs('0x7d1386') and 0x7d1387 in xrefs('0x7cd960') and 0x7d13da in xrefs('0x7cd989')) else 'FAIL')
print('NEG_Q1', 'PASS' if len(xrefs('0x7d1387'))==0 else 'FAIL')
print('POS_Q2', 'PASS' if (len([1 for a,m,o in body(0x7d13f8,0x7d140a) if a==0x7d13fc and o=='dword ptr [eax + 0x50], 0x87cb20'])==1 and len([1 for a,m,o in body(0x7d13f8,0x7d140a) if a==0x7d1403 and o=='dword ptr [eax + 0x14], 1'])==1) else 'FAIL')
print('NEG_Q2', 'PASS' if all(len([1 for f in rows if len(f)>=4 and t in f[3].lower()])==0 for t in ['b78239','87cb21']) else 'FAIL')
print('LF_ONLY', 'PASS' if bytes([13]) not in Path(__file__).read_bytes() and bytes([96]) not in Path(__file__).read_bytes() else 'FAIL')
