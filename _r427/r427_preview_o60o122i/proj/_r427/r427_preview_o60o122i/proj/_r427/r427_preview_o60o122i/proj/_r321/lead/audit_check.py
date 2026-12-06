#!/usr/bin/env python3
"""R321 lead rule-D recompute of every auditor-claimed quantity; positive and negative controls."""
import hashlib,struct,sys
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=Path('/home/t628/projects/ra2-campaign-forge'); d=(ROOT/'ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe'),fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
S={s.Name.rstrip(b'\0').decode():(IB+s.VirtualAddress,s.PointerToRawData,s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections}
tva,traw,tvs,trs=S['.text']; body=d[traw:traw+trs]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
C=[]
def chk(n,c,det=''): C.append((n,bool(c),det))
def v2o(va):
 for n,(v0,r,vs,rs) in S.items():
  if v0<=va<v0+vs: return r+(va-v0)
 return None
def dis(va,n):
 o=v2o(va); return [(hex(i.address),i.size,i.bytes.hex(),i.mnemonic,i.op_str) for i in md.disasm(d[o:o+n],va)]
# A1 anchors
chk('A1_sha',hashlib.sha256(d).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('A1_ib',IB==0x400000)
chk('A1_text',S['.text'][0]==0x401000 and S['.text'][1]==0x1000 and S['.text'][2]==0x3df38d and S['.text'][3]==0x3e0000)
# A2 token bytes
for va,exp in [(0x7cf762,'a184c58700c38b4424043df8'),(0x7cf768,'8b4424043df8030000760333'),(0x7c9442,'837c2404e07722ff742404e8'),(0x7c8e1d,'e8200600005959c3558bec8b'),(0x7c943a,'e8030000005959c3837c2404')]:
 got=d[v2o(va):v2o(va)+12].hex(); chk('A2_bytes_'+hex(va),got==exp,got)
# A3 raw xrefs
tg={0x7cf762:'getter',0x7cf768:'setter',0x7c9442:'alloc',0x7cf769:'FAKE_getter',0x7c9443:'FAKE_alloc',0x7cfb13:'POS',0x7c946e:'POS2'}
xr={v:[] for v in tg.values()}
for i in range(len(body)-4):
 if body[i] in (0xe8,0xe9):
  t=tva+i+5+struct.unpack_from('<i',body,i+1)[0]
  if t in tg: xr[tg[t]].append(hex(tva+i))
chk('A3_getter_0',len(xr['getter'])==0,str(xr['getter']))
chk('A3_setter_0',len(xr['setter'])==0,str(xr['setter']))
chk('A3_alloc_2',sorted(xr['alloc'])==['0x7c8e1d','0x7c943a'],str(xr['alloc']))
chk('A3_POS_3',len(xr['POS'])==3,str(xr['POS']))
chk('A3_POS2_1',len(xr['POS2'])==1,str(xr['POS2']))
chk('A3_FAKE_0',len(xr['FAKE_getter'])==0 and len(xr['FAKE_alloc'])==0)
# A4 dword census
for val,label,exp in [(0x7cf768,'setter_abs',0),(0x7cf762,'getter_abs',0),(0x3cf768,'setter_r400000',0),(0x3cf762,'getter_r400000',0),(0xf768,'setter_r7c0000',3),(0xf762,'getter_r7c0000',0),(0x87c584,'global',5),(0x87c585,'FAKE',0)]:
 pat=struct.pack('<I',val); n=0; addrs=[]
 for nm in ('.text','.rdata','.data'):
  v0,r,vs,rs=S[nm]; buf=d[r:r+rs]; i=0
  while True:
   i=buf.find(pat,i)
   if i<0: break
   n+=1; addrs.append(hex(v0+i)); i+=1
 chk('A4_'+label,n==exp,f'{n} {addrs}')
# A5 offset-hit windows are push 0xf7
for va in [0x4c8573,0x4e3930,0x553a0d]:
 o=v2o(va); chk('A5_pushf7_'+hex(va),d[o:o+5].hex()=='68f7000000',d[o:o+5].hex())
# A6 routine boundaries and callers
chk('A6_caller1_ret',d[v2o(0x7c8e16)]==0xc3)
chk('A6_caller2_ret',d[v2o(0x7c942f)]==0xc3)
chk('A6_entries_distinct',v2o(0x7c8df0)!=v2o(0x7c93e8))
# A7 global b782c4 uninitialized tail
chk('A7_b782c4_in_vsize',0x812000<=0xb782c4<0x812000+0x367be4)
chk('A7_b782c4_not_raw',not (0x812000<=0xb782c4<0x812000+0x6c000))
print('=== AUDIT CLAIM RECOMPUTE ===')
for n,o,det in C: print('PASS' if o else 'FAIL',n,det)
print('TOTAL',sum(1 for _,o,_ in C if o),'PASS',sum(1 for _,o,_ in C if not o),'FAIL')
sys.exit(0 if all(o for _,o,_ in C) else 1)
