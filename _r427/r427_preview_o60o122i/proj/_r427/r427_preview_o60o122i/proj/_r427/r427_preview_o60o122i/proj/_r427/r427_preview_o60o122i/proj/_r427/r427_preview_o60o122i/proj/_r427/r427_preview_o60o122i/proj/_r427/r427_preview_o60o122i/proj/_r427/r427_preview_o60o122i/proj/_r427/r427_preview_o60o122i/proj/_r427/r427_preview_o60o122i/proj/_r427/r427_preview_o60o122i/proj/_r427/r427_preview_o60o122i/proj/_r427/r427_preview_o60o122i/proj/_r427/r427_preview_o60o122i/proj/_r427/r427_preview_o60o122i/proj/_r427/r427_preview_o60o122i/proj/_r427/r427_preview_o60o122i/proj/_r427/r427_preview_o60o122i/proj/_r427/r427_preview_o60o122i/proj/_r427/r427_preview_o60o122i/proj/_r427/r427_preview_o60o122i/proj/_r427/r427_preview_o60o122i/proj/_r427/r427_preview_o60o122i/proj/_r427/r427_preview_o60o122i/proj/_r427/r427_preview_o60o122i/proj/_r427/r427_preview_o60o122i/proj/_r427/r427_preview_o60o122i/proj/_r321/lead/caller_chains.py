#!/usr/bin/env python3
"""R321 lead independent caller-chain recovery from raw bytes; streaming, controls."""
import hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'; d=EXE.read_bytes()
pe=pefile.PE(str(EXE),fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
sec={s.Name.rstrip(b'\0').decode():(IB+s.VirtualAddress,s.PointerToRawData,s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections}
tva,traw,tvs,trs=sec['.text']
body=d[traw:traw+trs]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False

def v2o(va):
    for n,(va0,raw,vs,rs) in sec.items():
        if va0<=va<va0+vs: return raw+(va-va0)
    return None
def dis(va,n):
    o=v2o(va)
    return [(hex(i.address),i.size,i.bytes.hex(),i.mnemonic,i.op_str) for i in md.disasm(d[o:o+n],va)]
def raw_xrefs(targets):
    out={hex(t):[] for t in targets}
    for i in range(len(body)-4):
        if body[i] in (0xe8,0xe9):
            rel=struct.unpack_from('<i',body,i+1)[0]
            tgt=tva+i+5+rel
            if tgt in targets: out[hex(tgt)].append(hex(tva+i))
    return out

# Disassemble around both retry call sites and print full rows
WINDOWS=[(0x7c8d80,0x1a0,'caller1_window'),(0x7c9380,0xf0,'caller2_window'),(0x7c9442,0x50,'retry_body')]
wins=[]
for va,n,lab in WINDOWS:
    wins.append({'label':lab,'start':hex(va),'rows':dis(va,n)})

# find candidate routine boundaries by scanning for standard prologue push ebp; mov ebp,esp (55 8bec)
# and ret/int3 near each site
prolog=[]
pat=bytes([0x55,0x8b,0xec])
i=0
while True:
    i=body.find(pat,i)
    if i<0: break
    va=tva+i
    if 0x7c8000<=va<=0x7ca000: prolog.append(hex(va))
    i+=1
rets=[]
for pos in range(0x7c8d00-tva,0x7c9500-tva):
    if body[pos] in (0xc3,0xcc): rets.append(hex(tva+pos))

# all raw E8/E9 xrefs to known anchors
xr=raw_xrefs({0x7c8e1d,0x7c943a,0x7c9442,0x7c946e,0x7c8d80,0x7c9380,0x7c8e00,0x7c9400})

# controls
C=[]
def chk(n,c,det=''): C.append((n,bool(c),det))
chk('sha256',hashlib.sha256(d).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('caller1_E8',d[v2o(0x7c8e1d):v2o(0x7c8e1d)+5].hex()=='e820060000')
chk('caller2_E8',d[v2o(0x7c943a):v2o(0x7c943a)+5].hex()=='e803000000')
chk('retry_inbound_2',sorted(xr['0x7c9442'])==['0x7c8e1d','0x7c943a'],str(xr['0x7c9442']))
chk('prologues_found',len(prolog)>=5,str(prolog[:20]))
chk('rets_found',len(rets)>=5,str(rets[:20]))
chk('window_rows_positive',all(len(w['rows'])>20 for w in wins),str([len(w['rows']) for w in wins]))
chk('fake_target_no_xrefs',len(xr.get('0x7c9443',[]))==0)

print('SHA',hashlib.sha256(d).hexdigest())
print('PROLOG',prolog)
print('RETS',rets[:60])
print('XREFS',xr)
for w in wins:
    print('===',w['label'],w['start'],'===')
    for r in w['rows']: print(r)
print('=== CONTROLS ===')
for n,o,det in C: print('PASS' if o else 'FAIL',n,det)
print('TOTAL',sum(1 for _,o,_ in C if o),'PASS',sum(1 for _,o,_ in C if not o),'FAIL')
sys.exit(0 if all(o for _,o,_ in C) else 1)
