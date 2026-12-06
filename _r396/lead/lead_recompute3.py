#!/usr/bin/env python3
"""R396 lead recompute part 3: aligned upstream windows from skipdata instruction stream."""
import json, hashlib
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
data=(ROOT/'ra2bench/gamemd.exe').read_bytes()
sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data); ib=pe.OPTIONAL_HEADER.ImageBase
s=next(x for x in pe.sections if x.Name.rstrip(b'\0')==b'.text')
tva=s.VirtualAddress+ib; raw=s.PointerToRawData; size=s.SizeOfRawData
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
records=[]; total=0
for base in range(tva,tva+size,0x10000):
    off=raw+(base-tva)
    chunk=data[off:off+min(0x10000,tva+size-base)]
    for i in md.disasm(chunk,base):
        total+=1
        records.append((i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    del chunk
addrs=[r[0] for r in records]
idx={a:i for i,a in enumerate(addrs)}
targets=[0x7c9461,0x7d1063,0x7d33df,0x7d06be,0x7d06e8]
upstream={}
for t in targets:
    i=idx[t]
    upstream[hex(t)]=[{'addr':hex(a),'bytes':b,'mnem':m,'ops':o} for a,b,m,o in records[max(0,i-14):i+3]]
controls=[]
def ctl(n,g,e): controls.append({'name':n,'got':g,'expected':e,'ok':g==e})
ctl('sha256',sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ctl('all_targets_in_stream',all(t in idx for t in targets),True)
ctl('e8_bytes_at_7c9461',next(b for a,b,_,_ in records if a==0x7c9461),'e882720000')
ctl('e8_bytes_at_7d1063',next(b for a,b,_,_ in records if a==0x7d1063),'e880f6ffff')
ctl('e8_bytes_at_7d33df',next(b for a,b,_,_ in records if a==0x7d33df),'e804d3ffff')
ctl('total_instructions_positive',total>1000000,True)
ctl('deadbeef_hits',data.count(bytes.fromhex('efbeadde')),0)
res={'sha256':sha,'lite_total_instructions':total,'controls':controls,
     'all_controls_pass':all(c['ok'] for c in controls),'upstream':upstream}
(ROOT/'_r396/lead/lead_recompute3.json').write_text(json.dumps(res,ensure_ascii=False,indent=2))
print('sha',sha[:12],'insns',total,'controls',sum(c['ok'] for c in controls),'/',len(controls))
for t in [0x7c9461,0x7d1063,0x7d33df]:
    print('\n=== upstream',hex(t))
    for r in upstream[hex(t)][-12:]: print(r['addr'],r['bytes'],r['mnem'],r['ops'])
