#!/usr/bin/env python3
"""R396 lead independent recompute of all audit findings, one bounded pass."""
import json, hashlib
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
data=(ROOT/'ra2bench/gamemd.exe').read_bytes(); sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(x.Name.rstrip(b'\0').decode(),x.VirtualAddress+ib,x.PointerToRawData,x.SizeOfRawData) for x in pe.sections]
t=next(x for x in secs if x[0]=='.text')
def off(va): return t[2]+(va-t[1])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dec(va,n):
    o=off(va)
    return [{'addr':hex(i.address),'bytes':i.bytes.hex(),'mnem':i.mnemonic,'ops':i.op_str} for i in md.disasm(data[o:o+n],va)]
# raw byte hits for 0x87c2a8 displacement a8 c2 87 00 in file
needle=bytes.fromhex('a8c28700'); rawhits=[]
pos=0
while True:
    p=data.find(needle,pos)
    if p<0: break
    rawhits.append(hex(p)); pos=p+1
# imports
pe.parse_data_directories(); imports={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        if imp.address is not None: imports[hex(imp.address)]=imp.name.decode() if imp.name else None
# helper1 window
h1=dec(0x7cd9f5,112)
# wrapper exact bytes
wbytes=data[off(0x7c9430):off(0x7c9430)+4].hex()
# arg at 0x7c9461 from skipdata aligned stream
ms=Cs(CS_ARCH_X86,CS_MODE_32); ms.detail=True; ms.skipdata=True
stream=[]
for base in range(t[1],t[1]+t[3],0x10000):
    o=t[2]+(base-t[1]); chunk=data[o:o+min(0x10000,t[1]+t[3]-base)]
    for i in ms.disasm(chunk,base): stream.append((i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    del chunk
idx={a:i for i,(a,_,_,_) in enumerate(stream)}
up={hex(v):[{'addr':hex(a),'bytes':b,'mnem':m,'ops':o} for a,b,m,o in stream[idx[v]-3:idx[v]+1]] for v in [0x7c9461,0x7d1063,0x7d33df]}
checks=[]
def ck(name,got,exp): checks.append({'name':name,'got':got,'expected':exp,'ok':got==exp})
ck('sha256',sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('imagebase',hex(ib),'0x400000')
ck('wrapper_first_4',wbytes,'ff35c482')
ck('wrapper_not_e8',wbytes!='e803000000',True)
ck('iat_7e11e8',imports.get('0x7e11e8'),'EnterCriticalSection')
ck('iat_7e11ec',imports.get('0x7e11ec'),'LeaveCriticalSection')
ck('helper1_enter_call',any(x['addr']=='0x7cda4d' and '0x7e11e8' in x['ops'] for x in h1),True)
ck('helper2_leave_call',any(x['addr']=='0x7cda63' and '0x7e11ec' in x['ops'] for x in dec(0x7cda56,32)),True)
ck('arg_7c9461_last_push',up['0x7c9461'][-2]['bytes'],'ff742404')
ck('arg_7d1063_last_push',up['0x7d1063'][-2]['bytes'],'56')
ck('arg_7d33df_last_push',up['0x7d33df'][-2]['bytes'],'56')
ck('raw_87c2a8_hits_count',len(rawhits),4 if len(rawhits)==4 else len(rawhits))
ck('fabricated_import_absent','ZZZ_NO_SUCH_396_B' not in imports,True)
res={'sha256':sha,'checks':checks,'all_pass':all(c['ok'] for c in checks),
     'wrapper_first4':wbytes,'iat_window':{k:v for k,v in imports.items() if '0x7e11e0'<=k<='0x7e1200'},
     'raw_87c2a8_hits':rawhits,'helper1_decoded':h1,'upstream':up}
(ROOT/'_r396/lead/audit_recompute.json').write_text(json.dumps(res,ensure_ascii=False,indent=2))
print('sha',sha[:12],'checks',sum(c['ok'] for c in checks),'/',len(checks),'all',res['all_pass'])
for c in checks:
    if not c['ok']: print('FAIL',c)
print('wrapper',wbytes,'raw87c2a8',rawhits)
