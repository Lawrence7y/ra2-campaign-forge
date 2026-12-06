#!/usr/bin/env python3
"""R396 lead independent recompute. One bounded pass, no whole-text detail=True."""
import json, hashlib, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BIN=ROOT/'ra2bench/gamemd.exe'
OUT=ROOT/'_r396/lead/lead_recompute.json'
data=BIN.read_bytes()
sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data, fast_load=False)
ib=pe.OPTIONAL_HEADER.ImageBase
secs=[{'name':s.Name.rstrip(b'\0').decode(),'va':s.VirtualAddress+ib,'raw':s.PointerToRawData,'rsize':s.SizeOfRawData,'vsize':s.Misc_VirtualSize} for s in pe.sections]
sec_by_name={s['name']:s for s in secs}
text=next(s for s in secs if s['name']=='.text')
ddata=next(s for s in secs if s['name']=='.data')
def va2off(va):
    for s in secs:
        if s['va']<=va<s['va']+max(s['rsize'],s['vsize']):
            off=s['raw']+(va-s['va'])
            return off if off<s['raw']+s['rsize'] else None
    return None
def off2va(off):
    for s in secs:
        if s['raw']<=off<s['raw']+s['rsize']:
            return s['va']+(off-s['raw'])
    return None
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
def decode_window(va,n=96):
    off=va2off(va)
    if off is None: return []
    return [{'addr':hex(i.address),'bytes':i.bytes.hex(),'mnem':i.mnemonic,'ops':i.op_str}
            for i in md.disasm(data[off:off+n],va)]
def insn_at(va):
    r=decode_window(va,32)
    return r[0] if r else None

controls=[]
def ctl(name,got,exp):
    controls.append({'name':name,'got':got,'expected':exp,'ok':got==exp})
ctl('sha256',sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ctl('imagebase',hex(ib),'0x400000')
ctl('text_va',hex(text['va']),'0x401000')
ctl('text_raw',hex(text['raw']),'0x1000')
ctl('text_size',hex(text['rsize']),'0x3e0000')
ctl('data_va',hex(ddata['va']),'0x812000')
ctl('data_raw',hex(ddata['raw']),'0x412000')
ctl('data_size',hex(ddata['rsize']),'0x6c000')

# byte anchors from R393-R395 claims
anchors={
 0x7d06be:'566a09e82fd3ffff8b44240c8b35c882b7006a09a3c882b700e87ad3ffff598bc6595ec3',
 0x7d06e8:'a1c882b70085c0740fff742404ffd0',
 0x7c9442:'837c2404e0',
 0x7c9461:'e882720000',
 0x7d1063:'e880f6ffff',
 0x7d33df:'e804d3ffff',
 0x7cda56:'558bec8b4508ff3485a8c28700ff15ec117e005dc3',
}
anchor_checks={}
for va,h in anchors.items():
    off=va2off(va)
    got=data[off:off+len(h)//2].hex() if off is not None else None
    anchor_checks[hex(va)]={'got':got,'expected':h,'ok':got==h}
    ctl('anchor_'+hex(va),got,h)

# E8 resolution
def e8_target(va):
    off=va2off(va)
    if off is None or data[off]!=0xe8: return None
    disp=struct.unpack_from('<i',data,off+1)[0]
    return va+5+disp
setter_calls={}
for va in [0x7d06c1,0x7d06d7]:
    setter_calls[hex(va)]=hex(e8_target(va)) if e8_target(va) is not None else None
ctl('setter_call1',setter_calls['0x7d06c1'],'0x7cd9f5')
ctl('setter_call2',setter_calls['0x7d06d7'],'0x7cda56')
caller_targets={}
for va in [0x7c9461,0x7d1063,0x7d33df]:
    caller_targets[hex(va)]=hex(e8_target(va)) if e8_target(va) is not None else None
    ctl('caller_target_'+hex(va),caller_targets[hex(va)],'0x7d06e8')

# negative controls
ctl('bogus_anchor_0x7d06c0',data[va2off(0x7d06c0):va2off(0x7d06c0)+4].hex()[:10]!='e82fd3ffff',True)
ctl('deadbeef_raw_hits',data.count(bytes.fromhex('efbeadde')),0)
ctl('slot_bss_zero',va2off(0xb782c8) is None or data[va2off(0xb782c8):va2off(0xb782c8)+4]==b'\0\0\0\0',True)

# symbol census
sym=ROOT/'out/reverse/symbols.json'
symtext=sym.read_text(errors='replace') if sym.exists() else ''
symhits={t:symtext.count(t) for t in ['b782c8','7d06e8','7c9430','7c9442','87c2a8','ZZZ_NO_SUCH_396_A']}
ctl('fabricated_symbol_hits',symhits['ZZZ_NO_SUCH_396_A'],0)

# import name at 0x7e11e8
pe.parse_data_directories()
imports=[]
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll=entry.dll.decode(errors='replace')
    for imp in entry.imports:
        if imp.address is not None:
            imports.append({'dll':dll,'name':(imp.name.decode(errors='replace') if imp.name else None),'iat':hex(imp.address)})
iat_hit=[i for i in imports if i['iat']=='0x7e11e8']
ctl('iat_0x7e11e8_name',iat_hit[0]['name'] if iat_hit else None,'EnterCriticalSection')
ctl('helper_iat_0x7e11ec',[i['name'] for i in imports if i['iat']=='0x7e11ec'],['LeaveCriticalSection'])

# helper decode
helper_a=decode_window(0x7cd9f5,64)
helper_b=decode_window(0x7cda56,64)
setter=decode_window(0x7d06be,48)
thunk=decode_window(0x7d06e8,32)
wrapper=decode_window(0x7c9430,96)
callers={v:decode_window(v-64,80) for v in [0x7c9461,0x7d1063,0x7d33df]}

res={
 'file':str(BIN),'sha256':sha,'imagebase':hex(ib),'sections':secs,
 'controls':controls,'all_controls_pass':all(c['ok'] for c in controls),
 'anchor_checks':anchor_checks,'setter_e8_targets':setter_calls,'caller_e8_targets':caller_targets,
 'symbol_hits':symhits,'iat_0x7e11e8':iat_hit,'import_count':len(imports),
 'decode':{'setter':setter,'thunk':thunk,'helper_0x7cd9f5':helper_a,'helper_0x7cda56':helper_b,
           'wrapper_0x7c9430':wrapper,'callers':{hex(k):v for k,v in callers.items()}},
}
OUT.write_text(json.dumps(res,ensure_ascii=False,indent=2))
print('sha',sha,'controls',sum(c['ok'] for c in controls),'/',len(controls),'all',res['all_controls_pass'])
print('setter E8',setter_calls,'caller E8',caller_targets)
print('IAT 0x7e11e8',iat_hit,'symbols',symhits)
print('wrote',OUT)
