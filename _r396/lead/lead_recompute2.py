#!/usr/bin/env python3
"""R396 lead recompute part 2: IAT pair, aligned caller windows via skipdata resync."""
import json, hashlib
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_SKIPDATA, CS_OPT_SKIPDATA_SETUP

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
data=(ROOT/'ra2bench/gamemd.exe').read_bytes()
sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data)
ib=pe.OPTIONAL_HEADER.ImageBase
s=next(x for x in pe.sections if x.Name.rstrip(b'\0')==b'.text')
tva=s.VirtualAddress+ib; raw=s.PointerToRawData; size=s.SizeOfRawData
def va2off(va): return raw+(va-tva)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True; md.detail=True
# aligned instruction starts near each call via resynced scan from .text start in 64KB chunks
targets={0x7c9461,0x7d1063,0x7d33df,0x7d06be,0x7d06e8}
starts={}
for base in range(tva,tva+size,0x10000):
    off=va2off(base); chunk=data[off:off+min(0x10000,tva+size-base)]
    for i in md.disasm(chunk,base):
        if i.address in targets or any(i.address<a<i.address+i.size for a in targets):
            starts[i.address]=i.bytes.hex()
    del chunk
md2=Cs(CS_ARCH_X86,CS_MODE_32); md2.detail=True
def decode(va,n=80):
    off=va2off(va)
    return [{'addr':hex(i.address),'bytes':i.bytes.hex(),'mnem':i.mnemonic,'ops':i.op_str}
            for i in md2.disasm(data[off:off+n],va)]
windows={hex(v):decode(v-48,96) for v in sorted(targets)}
pe.parse_data_directories()
iat={}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in entry.imports:
        if imp.address is not None and 0x7e11e0<=imp.address<=0x7e1200:
            iat[hex(imp.address)]=imp.name.decode() if imp.name else None
controls=[]
def ctl(n,g,e): controls.append({'name':n,'got':g,'expected':e,'ok':g==e})
ctl('sha256',sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ctl('all_targets_aligned',sorted(hex(x) for x in targets),sorted(hex(x) for x in starts.keys()))
ctl('iat_7e11e8',iat.get('0x7e11e8'),'EnterCriticalSection')
ctl('iat_7e11ec',iat.get('0x7e11ec'),'LeaveCriticalSection')
res={'sha256':sha,'controls':controls,'all_controls_pass':all(c['ok'] for c in controls),
     'aligned_starts':{hex(k):v for k,v in starts.items()},'iat_window':iat,'windows':windows}
(ROOT/'_r396/lead/lead_recompute2.json').write_text(json.dumps(res,ensure_ascii=False,indent=2))
print('sha',sha[:12],'controls',sum(c['ok'] for c in controls),'/',len(controls),'all',res['all_controls_pass'])
print('IAT',iat)
print('aligned',sorted(hex(x) for x in starts))
for v in [0x7d1063,0x7d33df]:
    print('\n===',hex(v))
    for i in windows[hex(v)]:
        if int(i['addr'],16)>=v-24: print(i['addr'],i['bytes'],i['mnem'],i['ops'])
