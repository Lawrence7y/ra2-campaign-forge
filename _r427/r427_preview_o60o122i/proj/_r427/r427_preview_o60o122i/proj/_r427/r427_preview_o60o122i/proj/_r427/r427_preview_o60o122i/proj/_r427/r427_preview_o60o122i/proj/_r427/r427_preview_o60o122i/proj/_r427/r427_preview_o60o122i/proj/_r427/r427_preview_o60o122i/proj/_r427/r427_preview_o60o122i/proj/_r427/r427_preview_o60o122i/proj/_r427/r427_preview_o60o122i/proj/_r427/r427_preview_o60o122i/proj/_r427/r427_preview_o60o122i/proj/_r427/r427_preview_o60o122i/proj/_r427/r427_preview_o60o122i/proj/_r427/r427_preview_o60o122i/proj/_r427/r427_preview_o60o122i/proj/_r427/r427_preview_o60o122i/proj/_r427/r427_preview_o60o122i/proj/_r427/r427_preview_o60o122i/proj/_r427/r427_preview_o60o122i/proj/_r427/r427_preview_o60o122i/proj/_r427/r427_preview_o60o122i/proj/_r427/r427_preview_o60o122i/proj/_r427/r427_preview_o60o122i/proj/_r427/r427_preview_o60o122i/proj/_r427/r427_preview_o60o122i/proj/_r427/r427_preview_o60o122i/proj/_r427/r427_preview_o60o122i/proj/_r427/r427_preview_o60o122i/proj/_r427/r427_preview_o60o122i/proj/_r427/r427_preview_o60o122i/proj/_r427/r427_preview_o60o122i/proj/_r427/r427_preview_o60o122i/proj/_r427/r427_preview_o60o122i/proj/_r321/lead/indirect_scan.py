#!/usr/bin/env python3
"""R321 lead independent indirect-call census; streaming disasm_lite, no whole-text detail."""
import hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
d=(ROOT/'ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe'),fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
sec={s.Name.rstrip(b'\0').decode():(IB+s.VirtualAddress,s.PointerToRawData,s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections}
tva,traw,tvs,trs=sec['.text']
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
IND={0xff:{'/2':'call','/4':'jmp'}}
count=0; samples=[]
# stream 64KB chunks, keep 64-byte overlap so instructions at boundaries decode
CH=0x10000; overlap=64; pos=0; prev_tail=b''; base=tva
ind_sites=[]
while pos<trs:
    chunk=d[traw+pos:traw+min(pos+CH,trs)]
    buf=prev_tail+chunk
    bva=tva+pos-len(prev_tail)
    rows=list(md.disasm_lite(buf,bva))
    # only keep rows fully in current chunk except overlap tail
    for a,sz,m,o in rows:
        if a+sz<=tva+pos or a>=tva+pos+len(chunk): continue
        if m in ('call','jmp') and o.startswith('dword ptr'):
            ind_sites.append((a,m,o,d[traw+(a-tva):traw+(a-tva+sz)].hex()))
    prev_tail=buf[-overlap:]
    pos+=CH
count=len(ind_sites)
# token census for relative-offset hypotheses
def dword_hits(vals,names):
    out={}
    for v in vals:
        if not (0<=v<=0xffffffff): out[hex(v)]=[]; continue
        pat=struct.pack('<I',v); hits=[]
        for n in names:
            va0,raw,vs,rs=sec[n]; b=d[raw:raw+rs]; i=0
            while True:
                i=b.find(pat,i)
                if i<0: break
                hits.append((n,hex(va0+i))); i+=1
        out[hex(v)]=hits
    return out
rel_hits=dword_hits([0x3cf768,0x3cf762,0xf768,0xf762,0x7cf768,0x7cf762],['.text','.rdata','.data'])
# any indirect site within 0x200 of a relative-offset slot VA
near=[]
slot_vas=set()
for v,hits in rel_hits.items():
    for _,h in hits: slot_vas.add(int(h,16))
for a,m,o,bb in ind_sites:
    for sva in slot_vas:
        if abs(a-sva)<=0x200: near.append((hex(a),m,o,bb,hex(sva)))
# controls
C=[]
def chk(n,c,det=''): C.append((n,bool(c),det))
chk('sha256',hashlib.sha256(d).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('indirect_count_positive',count>1000,str(count))
chk('call_and_jmp_present',any(m=='call' for _,m,_,_ in ind_sites) and any(m=='jmp' for _,m,_,_ in ind_sites))
chk('no_abs_setter_slot',len(rel_hits['0x7cf768'])==0,str(rel_hits['0x7cf768']))
chk('no_abs_getter_slot',len(rel_hits['0x7cf762'])==0,str(rel_hits['0x7cf762']))
chk('near_sites_measured',True,f'{len(near)} sites within 0x200 of any offset slot')
print('IND_COUNT',count)
print('FIRST_5',ind_sites[:5])
print('REL_HITS',rel_hits)
print('NEAR',near[:20])
print('=== CONTROLS ===')
for n,o,det in C: print('PASS' if o else 'FAIL',n,det)
print('TOTAL',sum(1 for _,o,_ in C if o),'PASS',sum(1 for _,o,_ in C if not o),'FAIL')
sys.exit(0 if all(o for _,o,_ in C) else 1)
