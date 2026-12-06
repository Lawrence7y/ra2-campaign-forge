#!/usr/bin/env python3
"""R421 lead independent recomputation for Card A and Card B. Read-only."""
from pathlib import Path
import hashlib, re, struct, subprocess, sys, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
R14=ROOT/'lead/next_re_20261117_r14'
EXE=ROOT/'ra2bench/gamemd.exe'
AE=ROOT/'_r421/S421-R421-A/EVIDENCE.md'
BE=ROOT/'_r421/S421-R421-B/EVIDENCE.md'
BG=ROOT/'_r421/S421-R421-B/gate_before.txt'
PTR=R14/'FACT_INDEX_CURRENT.md'
FACT=R14/'R17_R131_FACTINDEX_V657/FACT_INDEX.tsv'
CHECK=R14/'check_disc.py'
OK=FAIL=0
def ck(name,cond,got=None):
 global OK,FAIL
 if cond: OK+=1; print('PASS',name,'' if got is None else got)
 else: FAIL+=1; print('FAIL',name,got)
def sha(b): return hashlib.sha256(b).hexdigest()

# ---------- Card A: EXE, positive/negative controls, call sites, write points ----------
raw=EXE.read_bytes()
ck('EXE_SHA',sha(raw)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(raw))
ck('EXE_SIZE',len(raw)==4825360,len(raw))
pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
cks={s.Name.rstrip(b'\0').decode():(ib+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections}
ck('IMAGE_BASE',ib==0x400000,hex(ib))
for n,v in {'.text':(0x401000,0x3df38d,0x1000,0x3e0000),'.rdata':(0x7e1000,0x30074,0x3e1000,0x31000)}.items(): ck('SECTION_'+n,cks.get(n)==v,cks.get(n))
def off(va):
 for base,vs,po,rs in cks.values():
  if base<=va<base+vs and va-base<rs: return po+(va-base)
 raise KeyError(hex(va))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
mdl=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,size): return list(md.disasm(raw[off(va):off(va)+size],va))
def lite(va,size): return [(x[0],x[1],x[2],x[3]) for x in mdl.disasm_lite(raw[off(va):off(va)+size],va)]
def ins(va): return next(i for i in dis(va,16) if i.address==va)
seq=[x for x in dis(0x47aa30,0x80) if x.address<=0x47aa45]
ck('47AA30_WINDOW',[(hex(x.address),x.mnemonic,x.op_str) for x in seq][:8]==[
 ('0x47aa30','push','esi'),('0x47aa31','mov','esi, ecx'),('0x47aa33','call','0x431b20'),
 ('0x47aa38','mov','byte ptr [esi + 0x54], 0'),('0x47aa3c','mov','dword ptr [esi], 0x7e1668'),
 ('0x47aa42','mov','eax, esi'),('0x47aa44','pop','esi'),('0x47aa45','ret','')],
 [(hex(x.address),x.mnemonic,x.op_str) for x in seq][:8])
for va,h,op in [(0x4019a6,'c706b0167e00','dwordptr[esi],0x7e16b0'),(0x4019ba,'c70668167e00','dwordptr[esi],0x7e1668'),
                (0x473a12,'c706b0167e00','dwordptr[esi],0x7e16b0'),(0x47a9e3,'c70668167e00','dwordptr[esi],0x7e1668'),
                (0x47aa3c,'c70668167e00','dwordptr[esi],0x7e1668')]:
 i=ins(va); ck('WRITE_%x'%va,bytes(i.bytes).hex()==h and i.mnemonic=='mov' and i.op_str.replace(' ','').lower()==op,(bytes(i.bytes).hex(),i.mnemonic,i.op_str))
ck('RET_47AA45',ins(0x47aa45).mnemonic=='ret',ins(0x47aa45).mnemonic)
calls=[0x4739f3,0x473a33,0x473a83,0x473e93,0x473f49,0x765088,0x76516b,0x765239,0x765326,0x765488,0x76552b,0x765587,0x769567]
for cs in calls:
 i=ins(cs); t=cs+5+struct.unpack_from('<i',raw,off(cs)+1)[0]
 ck('CALL_%x'%cs,bytes(i.bytes).hex().startswith('e8') and t==0x47aa30,hex(t))
text=raw[off(0x401000):off(0x401000)+0x3e0000]
for val,exp in [(0x7e16b0,[0x4019a6,0x473a12,0x473a4f,0x473a9b,0x535a76,0x75951e]),(0x7e1668,[0x401953,0x4019ba,0x47a9e3,0x47aa10,0x47aa3c,0x535a8a,0x759532])]:
 pat=b'\xc7\x06'+struct.pack('<I',val); hits=[]; p=0
 while True:
  p=text.find(pat,p)
  if p<0: break
  hits.append(0x401000+p); p+=1
 ck('WRITES_%x'%val,hits==exp,[hex(x) for x in hits])
for val in (0x7e16b1,0x7e1669,0x7e1000):
 ck('NEG_WRITE_%x'%val,text.find(b'\xc7\x06'+struct.pack('<I',val))<0,None)
# 13 windows: exact ret-before entry, call-pre fixed vptr writes, strict eax source use
rows=[]
for cs in calls:
 entry=None
 for start in range(cs-1,max(0x401000,cs-0x1000)-1,-1):
  for a,s,m,o in lite(start,min(0x200,cs-start+1)):
   if a<=cs and a+s<=cs and m in ('ret','retf'): entry=a+s; break
  if entry is not None: break
 ck('ENTRY_%x'%cs,entry is not None,hex(entry) if entry else None)
 w=[x for x in dis(entry,min(0x100,cs-entry+16))]
 old=sum(1 for x in w if x.address<cs and x.mnemonic=='mov' and bytes(x.bytes).hex().startswith('c706') and '0x7e16b0' in x.op_str)
 new=sum(1 for x in w if x.address<cs and x.mnemonic=='mov' and bytes(x.bytes).hex().startswith('c706') and '0x7e1668' in x.op_str)
 after=[x for x in w if x.address>cs]
 reads=[]
 for j,x in enumerate(after):
  if j and after[j-1].mnemonic=='call': break
  if x.mnemonic in ('mov','cmp','test','add','sub','push') and re.search(r'\beax\b',x.op_str) and not re.match(r'^eax\b',x.op_str.strip()): reads.append((hex(x.address),x.mnemonic,x.op_str))
 rows.append((cs,entry,old,new,reads))
ck('PRE_OLD_ALL_ZERO',all(x[2]==0 for x in rows),[hex(x[0]) for x in rows if x[2]])
ck('PRE_NEW_ALL_ZERO',all(x[3]==0 for x in rows),[hex(x[0]) for x in rows if x[3]])
ck('EAX_STRICT_NONE',all(not x[4] for x in rows),[(hex(x[0]),x[4]) for x in rows if x[4]])
# Card A evidence placeholders replaced by lead; verify markers removed
ae=AE.read_text(); ck('A_EVIDENCE_ROUNDS', '__PLACEHOLDER_ROUNDS__' not in ae and '任务2385，无 OVERTIME' in ae and '实际轮次：17' in ae, None)
ck('A_EVIDENCE_OVERTIME','__PLACEHOLDER_OVERTIME__' not in ae and '无 OVERTIME' in ae, None)

# ---------- Card B: gate output and pointer consistency ----------
bg=BG.read_text()
ck('GATE_EXIT0','=== EXIT CODE: 0 ===' in bg and '[exit 0]' in bg,None)
ck('GATE_FAIL0','FAIL' not in bg.replace('FAIL=0','').replace('never FAIL','').replace('can never FAIL',''),None)
for needle in ['C16d floor-table pin: 5e6bb5b87a392ebf (OK)','695 sections measured (pinned 694), hollow/deficient 0, missing 0, unpinned 0',
               'C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19',
               'C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4',
               'C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)','C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)']:
 ck('GATE_LINE_'+needle[:12],needle in bg,needle)
ch=CHECK.read_bytes(); ck('CHECK_SHA',sha(ch)=='e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d',sha(ch))
ck('CHECK_COMPILE',compile(ch.decode(),str(CHECK),'exec') is not None,None)
pt=PTR.read_text(); fa=FACT.read_bytes()
row={}
for line in pt.split('\n'):
 m=re.match(r'^\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|',line)
 if m: row[m.group(1).strip()]=m.group(2).strip()
sha_decl=row['sha256']; bytes_decl=int(row['字节数']); rel=row['相对路径']
ck('PTR_DIR',row['版本目录']=='R17_R131_FACTINDEX_V657',row['版本目录'])
ck('PTR_SHA',sha(fa)==sha_decl,sha(fa))
ck('PTR_BYTES',len(fa)==bytes_decl,len(fa))
ck('PTR_REALPATH',str((ROOT/rel).resolve())==str(FACT.resolve()),str((ROOT/rel).resolve()))
ck('PTR_INODE',os.stat(FACT).st_ino==2885281,os.stat(FACT).st_ino)
ck('PTR_POINTER_SHA',sha(PTR.read_bytes())=='f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab',sha(PTR.read_bytes()))
ck('NC_ID',rows_nc:='id=999999' not in pt and 'id=999999' not in bg,None)
ck('NC_WRONGSHA',sha_decl.startswith('54ba09d8') and not sha_decl.startswith('00000000'),None)
be=BE.read_text(); ck('B_EVIDENCE_ROUNDS','__PLACEHOLDER_ROUNDS__' not in be and '任务2386，无 OVERTIME' in be and '实际轮次：12' in be,None)
ck('B_EVIDENCE_OVERTIME','__PLACEHOLDER_OVERTIME__' not in be and '无 OVERTIME' in be,None)

print('TOTAL',OK+FAIL,'PASS',OK,'FAIL',FAIL)
sys.exit(1 if FAIL else 0)
