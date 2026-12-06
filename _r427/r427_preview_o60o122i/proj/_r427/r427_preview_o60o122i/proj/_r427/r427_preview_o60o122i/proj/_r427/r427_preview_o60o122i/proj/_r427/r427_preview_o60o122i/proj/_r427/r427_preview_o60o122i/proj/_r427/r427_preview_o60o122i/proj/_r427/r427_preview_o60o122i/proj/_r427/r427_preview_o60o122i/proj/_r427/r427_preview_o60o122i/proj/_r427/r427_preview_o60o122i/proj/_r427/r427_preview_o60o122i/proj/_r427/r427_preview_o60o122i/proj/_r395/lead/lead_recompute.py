#!/usr/bin/env python3
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT/'ra2bench/gamemd.exe'
OUT = ROOT/'_r395/lead'
OUT.mkdir(parents=True, exist_ok=True)
data = BIN.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(BIN))
ib = pe.OPTIONAL_HEADER.ImageBase
sec = {s.Name.rstrip(b'\0').decode('ascii','replace'): s for s in pe.sections}
def va2off(va):
    for s in pe.sections:
        b = ib+s.VirtualAddress
        if b <= va < b+max(s.SizeOfRawData, s.Misc_VirtualSize):
            return s.PointerToRawData + va-b
    return None

checks=[]
def chk(name,got,exp):
    checks.append(dict(name=name,got=got,expected=exp,ok=got==exp))
chk('sha256',sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('imagebase',hex(ib),'0x400000')
for n,va,raw,size in [('.text',0x401000,0x1000,0x3e0000),('.data',0x812000,0x412000,0x6c000)]:
    s=sec[n]; chk(n+'_va',hex(ib+s.VirtualAddress),hex(va)); chk(n+'_raw',hex(s.PointerToRawData),hex(raw)); chk(n+'_size',hex(s.SizeOfRawData),hex(size))

def raw_dword_hits(val):
    pat=struct.pack('<I',val); out=[]; pos=0
    while True:
        p=data.find(pat,pos)
        if p<0: break
        out.append(p); pos=p+1
    return out
raw={hex(v):raw_dword_hits(v) for v in (0xb782c0,0xb782c4,0xb782c8,0xb782cc,0xdeadbeef)}
chk('raw_b782c8_offsets',[hex(x) for x in raw['0xb782c8']],['0x3d06cc','0x3d06d3','0x3d06e3','0x3d06e9'])
chk('deadbeef_hits',len(raw['0xdeadbeef']),0)

sym=ROOT/'out/reverse/symbols.json'
st=sym.read_text(encoding='utf-8',errors='replace') if sym.exists() else ''
symc={t:st.count(t) for t in ('b782c8','0xb782c8','B782C8','7d06e8','ZZZ_NO_SUCH_7D06E8')}
chk('fabricated_symbol',symc['ZZZ_NO_SUCH_7D06E8'],0)

dumps={}
for va,n in [(0xb782b8,32),(0xb782c8,16)]:
    o=va2off(va); b=data[o:o+n].ljust(n,b'\0')
    dumps[hex(va)]=dict(off=hex(o),bytes=b.hex(),dwords=[hex(x) for x in struct.unpack('<'+'I'*(len(b)//4),b)])
chk('slot_no_raw_bytes',dumps['0xb782c8']['bytes'],'00'*16)
chk('slot_zero',dumps['0xb782c8']['dwords'][0],'0x0')

imports=[]
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    dll=e.dll.decode('ascii','replace')
    for imp in e.imports:
        imports.append(dict(addr=hex(ib+imp.address),dll=dll,name=imp.name.decode('ascii','replace') if imp.name else None))
chk('b782c8_not_iat',any(x['addr']=='0xb782c8' for x in imports),False)

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
entry=0x7d06be
o=va2off(entry); win=[]
for i in md.disasm(data[o:o+48],entry):
    win.append(dict(addr=hex(i.address),bytes=i.bytes.hex(),mnem=i.mnemonic,ops=i.op_str))
    if i.mnemonic=='ret': break
chk('entry_push_esi',win[0]['bytes'],'56')
chk('entry_enter_critical',win[2]['bytes'],'e82fd3ffff')
chk('entry_write_slot',any(x['mnem']=='mov' and x['ops']=='dword ptr [0xb782c8], eax' for x in win),True)
chk('entry_leave_critical',any(x['bytes']=='e87ad3ffff' for x in win),True)
chk('entry_ret',win[-1]['mnem'],'ret')

skip=Cs(CS_ARCH_X86,CS_MODE_32); skip.detail=False; skip.skipdata=True
sc=0; slot_hits=[]; direct=[]
t=sec['.text']; base=ib+t.VirtualAddress
for i in skip.disasm(data[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData],base):
    sc+=1
    s=i.op_str.lower()
    if '0xb782c8' in s:
        slot_hits.append(dict(addr=hex(i.address),bytes=i.bytes.hex(),mnem=i.mnemonic,ops=i.op_str))
    if i.bytes and i.bytes[0] in (0xe8,0xe9) and len(i.bytes)>=5:
        tgt=i.address+len(i.bytes)+struct.unpack('<i',i.bytes[1:5])[0]
        if tgt==entry:
            direct.append(dict(addr=hex(i.address),bytes=i.bytes.hex(),target=hex(tgt),note='setter'))
        if tgt==0x7d06e8:
            direct.append(dict(addr=hex(i.address),bytes=i.bytes.hex(),target=hex(tgt),note='thunk'))
chk('skipdata_insn',sc,1394186)
chk('slot_ref_count',len(slot_hits),4)
chk('direct_thunk_callers',len(direct),3)

classes=[]; class_summary={}
for p in raw['0xb782c8']:
    containing=None
    for s in pe.sections:
        if s.PointerToRawData<=p<s.PointerToRawData+s.SizeOfRawData:
            containing=ib+s.VirtualAddress+(p-s.PointerToRawData)
    m=None
    for start,size in ((0x7d06be,48),(0x7d06e2,12),(0x7d06e8,24)):
        if start<=containing<start+size:
            o2=va2off(start)
            for i in md.disasm(data[o2:o2+size],start):
                if i.address<=containing<i.address+len(i.bytes):
                    m=i; break
            if m: break
    c=dict(hit_va=hex(containing),insn=hex(m.address) if m else None,bytes=m.bytes.hex() if m else None,mnem=m.mnemonic if m else None,ops=m.op_str if m else None)
    classes.append(c)
    kind='WRITE' if c['ops'] and c['ops'].startswith('dword ptr [0xb782c8]') else ('IMM' if c['mnem']=='xor' else 'READ')
    class_summary[c['hit_va']]=[c['mnem'],kind]
chk('write_hits',sum(1 for v in class_summary.values() if v[1]=='WRITE'),1)
chk('read_hits',sum(1 for v in class_summary.values() if v[1]=='READ'),3)
chk('immediate_hits',sum(1 for v in class_summary.values() if v[1]=='IMM'),0)

result=dict(file=str(BIN),sha256=sha,imagebase=hex(ib),controls=checks,all_controls_pass=all(c['ok'] for c in checks),
            raw_counts={k:len(v) for k,v in raw.items()},raw_offsets={k:[hex(x) for x in v] for k,v in raw.items()},
            dumps=dumps,symbol_counts=symc,import_count=len(imports),entry=dict(va=hex(entry),window=win),
            skipdata=dict(instructions=sc,slot_hits=slot_hits,direct_calls=direct),classification=classes,class_summary=class_summary)
(OUT/'lead_recompute.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(dict(all_controls_pass=result['all_controls_pass'],control_count=len(checks),
    failing=[x for x in checks if not x['ok']],skipdata_insn=sc,slot_ref_count=len(slot_hits),
    direct_calls=direct,raw_counts=result['raw_counts'],slot=dumps['0xb782c8']['dwords'][0],
    entry_window=win,class_summary=class_summary),ensure_ascii=False,indent=2))
