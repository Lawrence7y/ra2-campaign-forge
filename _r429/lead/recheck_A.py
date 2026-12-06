#!/usr/bin/env python3
"""R429 adversarial recheck of card A claim: exhaustive 0x7e3a2c write-site census.
Corrects worker's two false claims: zero raw hits / no static write. No business writes."""
import os,sys,json,struct,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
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
pat=struct.pack('<I',0x7e3a2c);i=0;hits=[]
while True:
 i=ex.find(pat,i)
 if i<0:break
 va=next((v+(i-p) for nm,v,vs,p,rs in secs if p<=i<p+rs),None)
 hits.append((i,va,sec_of(va) if va else None));i+=1
P=[];F=[]
def ok(n,c,d=''):
 (P if c else F).append((n,d));print(('PASS' if c else 'FAIL'),n,d)
ok('sha',hashlib.sha256(ex).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ok('0x7e3a2c raw hits = 4',len(hits)==4,str([(hex(o),hex(v),s) for o,v,s in hits]))
writes=[]
for o,va,sn in hits:
 candidates=[]
 for st in range(va-8,va+1):
  oo=off(st)
  if oo is None:continue
  for ins in md.disasm(ex[oo:oo+16],st):
   if ins.address<=va<ins.address+ins.size and ins.mnemonic=='mov' and ins.op_str.startswith('dword ptr [') and ins.op_str.endswith(', 0x7e3a2c'):
    candidates.append((ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str,sec_of(ins.address)))
 writes.append((va,candidates))
for va,c in writes:
 uc=[]
 for x in c:
  if x not in uc:uc.append(x)
 ok('write covering %x'%va,len(uc)==1,'%s'%uc)
ok('unique write-site count = 4',sum(1 for _,c in writes if c)==4)
# If any write found, card A conclusion H2 is false; check whether 0x7e3a2c is a table VA written as vptr.
ok('write destinations are [esi] or [eax]',all(c[0][3].startswith('dword ptr [esi],') or c[0][3].startswith('dword ptr [eax],') for _,c in writes if c))
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F,'hits':[(hex(o),hex(v),s) for o,v,s in hits],
           'writes':{hex(v):c for v,c in writes}},open(os.path.join(BASE,'_r429/lead/recheck_A.json'),'w'),indent=2)
sys.exit(1 if F else 0)
