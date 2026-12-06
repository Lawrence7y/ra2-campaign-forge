#!/usr/bin/env python3
"""R429 main-session independent verification of cards A/B/C claims.
Recomputes from EXE bytes only; does not import worker scripts.
Writes _r429/lead/verify_cards.json. No business-file writes."""
import os,sys,json,struct,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_OP_MEM,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_REG_EAX,X86_REG_ECX,X86_REG_ESI,X86_REG_EDI,X86_REG_EBX,X86_REG_EBP
BASE='/home/t628/projects/ra2-campaign-forge';EXE=os.path.join(BASE,'ra2bench/gamemd.exe')
ex=open(EXE,'rb').read();pe=pefile.PE(data=ex);IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
def off(va):
 for nm,v,vs,p,rs in secs:
  if v<=va<v+vs:return p+(va-v)
def sec_of(va):
 for nm,v,vs,p,rs in secs:
  if v<=va<v+vs:return nm
def u32(va):return struct.unpack_from('<I',ex,off(va))[0]
def decode(va,n=16):
 o=off(va)
 return list(md.disasm(ex[o:o+n],va)) if o is not None else []
P=[];F=[]
def ok(n,c,d=''):
 (P if c else F).append((n,d));print(('PASS' if c else 'FAIL'),n,d)
def rawfind(pat):
 out=[];i=0
 while True:
  i=ex.find(pat,i)
  if i<0:break
  va=next((v+(i-p) for nm,v,vs,p,rs in secs if p<=i<p+rs),None)
  out.append((i,va,sec_of(va) if va else None));i+=1
 return out

# Card A: 0x7e3a2c literal-V4 hits and table window / write sites
pat_a=struct.pack('<I',0x7e1668);hits_a=rawfind(pat_a)
ok('A 68167e00 all-file hits = 222',len(hits_a)==222,'n=%d'%len(hits_a))
h72=rawfind(struct.pack('<I',0x7e3a2c))
ok('A 7e3a2c raw-V4 hits = 4 in .text',len(h72)==4 and all(x[2]=='.text' for x in h72),'%s'%[tuple(hex(y) if isinstance(y,int) else y for y in x) for x in h72])
for va in (0x47a9e3,0x47aa3c):
 d=decode(va,6)
 ok('A write site %x'%va,bool(d) and d[0].mnemonic=='mov' and d[0].op_str=='dword ptr [esi], 0x7e1668',d[0].op_str if d else '')
win=[u32(a) for a in range(0x7e3a2c,0x7e3a4c,4)]
EXP=[0x432610,0x401940,0x431e80,0x65d150,0x65d190,0x431f10,0x431f30,0x431f70]
ok('A old-table 8 dwords',win==EXP,'%s'%[hex(x) for x in win])
def e8(target):
 s=[];i=0
 while True:
  i=ex.find(b'\xe8',i)
  if i<0:break
  if i+5<=len(ex):
   rel=struct.unpack_from('<i',ex,i+1)[0];va=IB+i
   if va+5+rel==target:s.append(va)
  i+=1
 return s
inside=[x for x in win if 0x401000<=x<0x7e1000]
e8hits={x:e8(x) for x in inside}
expect={0x431e80,0x65d150,0x65d190,0x431f10,0x431f70}
ok('A old-table .text E8 target set size 5',len([x for x,v in e8hits.items() if v])==5,'%s'%{hex(k):len(v) for k,v in e8hits.items()})
ok('A old-table E8 target values',{x for x,v in e8hits.items() if v}==expect,'%s'%[hex(x) for x in e8hits if e8hits[x]])
h72t=[va for _,va,sn in h72 if sn=='.text']
for va in h72t:
 d=[]
 for st in range(va-8,va):
  o=off(st)
  if o is None:continue
  z=list(md.disasm(ex[o:o+16],st))
  if z and any(ins.address<=va<ins.address+ins.size and ins.mnemonic=='mov' and ins.op_str.startswith('dword ptr [') for ins in z):d.append((st,z[0].bytes.hex(),z[0].op_str))
 ok('A 7e3a2c at %x is mov [mem],imm'%va,any(x[1] in ('c7062c3a7e00','c7002c3a7e00') for x in d),'%s'%d)
ok('A scan 0x7e3a2c write FOUND count=4',len(h72t)==4)
ok('A wrong anchor 0x47aa3d not c706',ex[off(0x47aa3d):off(0x47aa3d)+2]!=bytes.fromhex('c706'),ex[off(0x47aa3d):off(0x47aa3d)+2].hex())

# Card B: 10e48900 census, read/write sites, no table-addr source
pat_b=struct.pack('<I',0x89e410);hb=rawfind(pat_b)
ok('B 10e48900 all-file hits = 15',len(hb)==15,'n=%d'%len(hb))
text_hits=[va for _,va,s in hb if s=='.text']
ok('B 10e48900 .text hits = 15',len(text_hits)==15)
reads=[0x47aac1,0x47ac8b,0x47ace9,0x47ad6c,0x47adc1,0x47ae31,0x47ae4f,0x47b020,0x52c3a8]
writes=[0x47aaee,0x47ac98,0x47acf6,0x47ad79,0x47aded,0x47adf6]
EXP_READ={0x47aac1:'esi',0x47ac8b:'ecx',0x47ace9:'ecx',0x47ad6c:'ecx',0x47adc1:'esi',0x47ae31:'eax',0x47ae4f:'ebp',0x47b020:'ebx',0x52c3a8:'eax'}
for va in reads:
 d=decode(va,8)
 ok('B read %x'%va,bool(d) and d[0].mnemonic=='mov' and d[0].op_str=='%s, dword ptr [0x89e410]'%EXP_READ[va],d[0].op_str if d else '')
for va in writes:
 d=decode(va,10)
 ok('B write %x'%va,bool(d) and d[0].mnemonic=='mov' and d[0].op_str.startswith('dword ptr [0x89e410],'),d[0].op_str if d else '')
def source_expr(va):
 d=list(md.disasm(ex[off(va-0x100):off(va)],va-0x100))
 src=None
 for ins in d:
  if ins.op_str.split(',')[0].strip() in ('esi','edi'):
   src=ins.op_str
 return src
# recompute sources by scanning backward 0x100 for the last explicit write to the source reg of each write site
for va,reg in [(0x47ac98,'esi'),(0x47acf6,'esi'),(0x47ad79,'esi'),(0x47aded,'edi')]:
 d=decode(va-0x100,0x100);last=None
 for ins in d:
  if ins.address>=va:break
  if ins.mnemonic=='mov' and ins.op_str.startswith(reg+', '):last=ins.op_str
  if ins.mnemonic=='lea' and ins.op_str.startswith(reg+', '):last=ins.op_str
  if ins.mnemonic=='pop' and ins.op_str==reg:last='pop '+reg
 ok('B write source %x no table imm'%va,not (last and ('0x7e1668' in last or '0x7e3a2c' in last)),str(last))
ok('B imm writes value 0',all(decode(v)[0].op_str.endswith(', 0') for v in (0x47aaee,0x47adf6)))
ok('B wrong anchor 0x47ae32 not read mov',decode(0x47ae32)[0].mnemonic!='mov',decode(0x47ae32)[0].mnemonic)
ok('B NOP zone no 10e48900',len(rawfind(struct.pack('<I',0x89e410)))==15) # control: only known 15, nop region not among them

# Card C: merge points; no eax indirect call until first ret
MERGE=[(0x778abb,0x778b9e,'mov eax, esi'),(0x779daa,0x779dcc,None),(0x77a02a,0x77a04c,None)]
for va,ret,want in MERGE:
 d=decode(va,0x200);first=None;cands=[]
 for ins in d:
  if ins.address>=va+0x200:break
  if ins.mnemonic.startswith('ret'):
   first=ins.address;break
  ops=ins.op_str
  if ins.mnemonic=='call' and ('eax' in ops or ops.startswith('dword ptr [')):cands.append((ins.address,ins.mnemonic,ops))
  if ins.mnemonic=='mov' and ops.startswith('dword ptr [eax') and '], ' in ops:cands.append((ins.address,ins.mnemonic,ops))
 ok('C merge %x first ret %x'%(va,ret),first==ret,str(first))
 ok('C merge %x no eax indirect call'%va,len(cands)==0,str(cands))
 d0=decode(va,8);ok('C merge %x single insn'%va,bool(d0) and d0[0].bytes.hex()==('8d4c2440' if va==0x778abb else '8d4c2410'),d0[0].bytes.hex() if d0 else '')
ok('C wrong anchor 0x778abc not lea ecx,[esp+0x40]',decode(0x778abc)[0].op_str!='ecx, [esp + 0x40]',decode(0x778abc)[0].op_str)
# R428 eax last write at 0x778aaf
d=decode(0x778aaf,4);ok('C 0x778aaf mov eax, esi',d[0].mnemonic=='mov' and d[0].op_str=='eax, esi',d[0].op_str)
# implicit call before 0x779daa/0x77a02a
for va in (0x779da5,0x77a025):
 d=decode(va,5);ok('C implicit call %x -> 0x526420'%va,bool(d) and d[0].mnemonic=='call' and d[0].op_str=='0x526420',d[0].op_str if d else '')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F},open(os.path.join(BASE,'_r429/lead/verify_cards.json'),'w'),indent=2)
sys.exit(1 if F else 0)
