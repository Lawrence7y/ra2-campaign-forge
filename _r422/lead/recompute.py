#!/usr/bin/env python3
"""R422 lead independent recomputation (read-only). Card A static chain + controls."""
from pathlib import Path
import hashlib, struct, re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
OK=FAIL=0
def ck(name,cond,got=None):
 global OK,FAIL
 if cond: OK+=1; print('PASS',name,'' if got is None else got)
 else: FAIL+=1; print('FAIL',name,got)
def sha(b): return hashlib.sha256(b).hexdigest()

raw=EXE.read_bytes()
ck('EXE_SHA',sha(raw)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(raw))
ck('EXE_SIZE',len(raw)==4825360,len(raw))
pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs={s.Name.rstrip(b'\0').decode():(ib+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections}
ck('IMAGE_BASE',ib==0x400000,hex(ib))
for n,v in {'.text':(0x401000,0x3df38d,0x1000,0x3e0000),'.rdata':(0x7e1000,0x30074,0x3e1000,0x31000)}.items():
 ck('SECTION_'+n,secs.get(n)==v,secs.get(n))
def off(va):
 for b,vs,p,rs in secs.values():
  if b<=va<b+vs and va-b<rs: return p+va-b
 raise KeyError(hex(va))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
mdl=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n): return list(md.disasm(raw[off(va):off(va)+n],va))
def ins(va): return next(i for i in dis(va,16) if i.address==va)
def lite(va,n): return [(x[0],x[1],x[2],x[3]) for x in mdl.disasm_lite(raw[off(va):off(va)+n],va)]

# A1: 0x47aa30 exact function, no call 0x43ad00/0x47af10 inside
seq=[x for x in dis(0x47aa30,0x40) if x.address<=0x47aa45]
exp=[('0x47aa30','push','esi'),('0x47aa31','mov','esi, ecx'),('0x47aa33','call','0x431b20'),
     ('0x47aa38','mov','byte ptr [esi + 0x54], 0'),('0x47aa3c','mov','dword ptr [esi], 0x7e1668'),
     ('0x47aa42','mov','eax, esi'),('0x47aa44','pop','esi'),('0x47aa45','ret','')]
got=[(hex(x.address),x.mnemonic,x.op_str) for x in seq]
ck('47AA30_EXACT',got==exp,got)
ck('47AA30_NO_CALLS_43AD00_47AF10',all(x.mnemonic!='call' or x.op_str not in ('0x43ad00','0x47af10') for x in seq),None)

# A2: 0x43ad00/40/80 same 34-instruction shape, ordinary field writes not vptr read
for base in (0x43ad00,0x43ad40,0x43ad80):
 s=dis(base,0x40); writes=[(hex(x.address),x.op_str) for x in s if '[esi' in x.op_str]
 ck('INIT_WRITES_%x'%base,len(writes)==5 and any('[esi]' in o for _,o in writes) and any('[esi + 4]' in o for _,o in writes),writes)
 ck('INIT_RET_%x'%base,any(x.mnemonic=='ret' and x.address==base+0x2e for x in s),None)
 ck('INIT_VPTR_READ_%x'%base,all(x.mnemonic!='mov' or not re.fullmatch(r'(eax|edx), dword ptr \[esi\]',x.op_str) for x in s),None)

# A3: 0x47af10 vptr read -> indirect call pairs
pairs=[]
s=dis(0x47af10,0x60)
for i,x in enumerate(s):
 if x.mnemonic=='mov' and re.fullmatch(r'(eax|edx), dword ptr \[esi\]',x.op_str):
  for y in s[i+1:i+6]:
   if y.mnemonic=='call' and y.op_str.startswith('dword ptr ['):
    pairs.append((hex(x.address),x.op_str.replace(' ',''),hex(y.address),y.op_str.replace(' ',''))); break
ck('VPTR_PAIRS',pairs==[('0x47af22','eax,dwordptr[esi]','0x47af2a','dwordptr[eax+0x40]'),
                        ('0x47af3d','edx,dwordptr[esi]','0x47af42','dwordptr[edx+8]')],pairs)
# 0x47af10 writes [esi]? (no field store to object)
ck('AF10_NO_OBJECT_STORE',all(x.mnemonic!='mov' or not x.op_str.startswith('dword ptr [esi') for x in s),None)

# A4: three old->new chains: call 47aa30 -> call 43ad00 -> c706 old table
for entry,call1,call2,oldw in ((0x4739f0,0x4739f3,0x4739ff,0x473a12),
                               (0x473a30,0x473a33,0x473a3f,0x473a4f),
                               (0x473a80,0x473a83,0x473a8f,0x473a9b)):
 w=dis(entry,oldw-entry+8)
 i1=ins(call1); i2=ins(call2); i3=ins(oldw)
 ck('E8_47AA30_%x'%call1,i1.mnemonic=='call' and call1+5+struct.unpack_from('<i',raw,off(call1)+1)[0]==0x47aa30,None)
 ck('E8_43AD00_%x'%call2,i2.mnemonic=='call' and call2+5+struct.unpack_from('<i',raw,off(call2)+1)[0]==0x43ad00,None)
 ck('OLD_WRITE_%x'%oldw,bytes(i3.bytes).hex()=='c706b0167e00' and i3.op_str=='dword ptr [esi], 0x7e16b0',None)
 ck('CHAIN_ORDER_%x'%entry,call1<call2<oldw,None)

# A5: global c706 writes and controls
text=raw[off(0x401000):off(0x401000)+0x3e0000]
for val,exp in [(0x7e16b0,[0x4019a6,0x473a12,0x473a4f,0x473a9b,0x535a76,0x75951e]),
                (0x7e1668,[0x401953,0x4019ba,0x47a9e3,0x47aa10,0x47aa3c,0x535a8a,0x759532])]:
 pat=b'\xc7\x06'+struct.pack('<I',val); hits=[]; p=0
 while True:
  p=text.find(pat,p)
  if p<0: break
  hits.append(0x401000+p); p+=1
 ck('WRITES_%x'%val,hits==exp,[hex(x) for x in hits])
for val in (0x7e16b1,0x7e1669,0x7e1000):
 ck('NEG_WRITE_%x'%val,text.find(b'\xc7\x06'+struct.pack('<I',val))<0,None)
for va,h in [(0x47aa3c,'c70668167e00'),(0x47aa42,'8bc6'),(0x47aa45,'c3')]:
 x=ins(va); ck('CTRL_%x'%va,bytes(x.bytes).hex()==h,bytes(x.bytes).hex())

# B: Card B evidence recomputation (read-only)
R14DIR=ROOT/'lead/next_re_20261117_r14'
BE=ROOT/'_r422/S422-R422-B/EVIDENCE.md'
BG=ROOT/'_r422/S422-R422-B/gate_before.txt'
for name,exp in [('R14_COMMON.md',(3683118,1081,'6f81e3c582dd157ac6e05f1d143ca32499fb421d9b38043bcbd195f7544977fe')),
                 ('DISC_RECHECK.tsv',(10777,0,'31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314')),
                 ('DISC_UNVERIFIABLE.tsv',(3014,0,'5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61')),
                 ('R129_RETRACTED.tsv',(1557,0,'7de4d96677afa37cec4490e6ddabb7b7e0e66619ac4e187f027303fffaf5b8f7')),
                 ('check_disc.py',(83024,0,'e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d'))]:
 b=(R14DIR/name).read_bytes(); ck('B_SHA_'+name,(len(b),b.count(b'\r'),sha(b))==exp,(len(b),b.count(b'\r'),sha(b)))
common=(R14DIR/'R14_COMMON.md').read_text(errors='replace').splitlines()
ids=[3,4,11,12,13,14,15,17,22,26,27,28]
for n in ids:
 pat=re.compile(r'纪律\s*%d\s*·'%n)
 hits=[i+1 for i,l in enumerate(common) if pat.search(l)]
 ck('B_NATURAL_LINE_%d'%n,len(hits)>=1 and hits[0] in ([1878,2012,2356,2374,2425,2435,2462,2525,2724,3145,3273,3330]),hits[:4])
tab=(R14DIR/'DISC_RECHECK.tsv').read_text(errors='replace').splitlines()
pref=re.compile(r'(grep=|grepcount=|rows=|bytes=|exists=|none=)')
dist={}
for l in tab:
 m=pref.search(l)
 if m: dist[m.group(1)]=dist.get(m.group(1),0)+1
ck('B_C7_PREFIX',dist=={'grep=':24,'grepcount=':3,'rows=':4},dist)
gt=BG.read_text(errors='replace')
for key,frag in [('C7',"C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4"),
                 ('C11','C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19'),
                 ('C19','C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)'),
                 ('C20','C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)')]:
 ck('B_GATE_'+key,frag in gt,None)
ck('B_EVIDENCE_EXISTS',BE.exists() and '自然判据候选' in BE.read_text(errors='replace'),None)

print('TOTAL %d checks: %d PASS %d FAIL' % (OK+FAIL, OK, FAIL))
sys.exit(1 if FAIL else 0)
