import hashlib,struct
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
data=Path('ra2bench/gamemd.exe').read_bytes()
sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data,fast_load=True)
ib=pe.OPTIONAL_HEADER.ImageBase
sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
va0=ib+sec.VirtualAddress
raw0=sec.PointerToRawData
size=sec.SizeOfRawData
target=0x7D0A20
# correct raw-byte E8 scan: for each 0xE8 in .text, read rel32 and compute target from its own VA
hits=[]
for off in range(size-5):
    b=data[raw0+off]
    if b!=0xE8: continue
    rel=struct.unpack('<i',data[raw0+off+1:raw0+off+5])[0]
    va=va0+off
    if va+5+rel==target:
        hits.append(va)
print('sha',sha)
print('.text',hex(va0),hex(va0+size-1),'raw',hex(raw0),hex(raw0+size-1))
print('raw_scan_all_E8_target_count',len(hits))
print('raw_scan_all_E8_targets',[hex(x) for x in hits])
# verify byte anchors for all 11 claimed addresses
claimed=[0x7C9549,0x7C9660,0x7CC8DA,0x7CDDDB,0x7CDE0C,0x7CE014,0x7CE02C,0x7D0FCF,0x7D1013,0x7D48B1,0x7D5EDC]
ok=[]
for va in claimed:
    off=raw0+va-va0
    bb=data[off:off+5]
    if bb[0]!=0xE8:
        print('NOT_E8',hex(va),bb.hex()); continue
    rel=struct.unpack('<i',bb[1:5])[0]
    calc=va+5+rel
    ok.append((va,calc==target,bb.hex(),rel))
for va,isok,bb,rel in ok:
    print(f'{hex(va)} bytes={bb} rel={rel} target_ok={isok}')
print('all_11_anchor_valid',len(ok)==11 and all(x[1] for x in ok))
print('set_equal',set(hits)==set(claimed))
# wrong anchor byte test: E8 rel32 to target+1/+2 should be naturally possible elsewhere, record count
for delta in (1,2):
    c=0
    for off in range(size-5):
        if data[raw0+off]!=0xE8: continue
        rel=struct.unpack('<i',data[raw0+off+1:raw0+off+5])[0]
        if va0+off+5+rel==target+delta: c+=1
    print(f'raw_E8_to_target_plus_{delta}',c)
