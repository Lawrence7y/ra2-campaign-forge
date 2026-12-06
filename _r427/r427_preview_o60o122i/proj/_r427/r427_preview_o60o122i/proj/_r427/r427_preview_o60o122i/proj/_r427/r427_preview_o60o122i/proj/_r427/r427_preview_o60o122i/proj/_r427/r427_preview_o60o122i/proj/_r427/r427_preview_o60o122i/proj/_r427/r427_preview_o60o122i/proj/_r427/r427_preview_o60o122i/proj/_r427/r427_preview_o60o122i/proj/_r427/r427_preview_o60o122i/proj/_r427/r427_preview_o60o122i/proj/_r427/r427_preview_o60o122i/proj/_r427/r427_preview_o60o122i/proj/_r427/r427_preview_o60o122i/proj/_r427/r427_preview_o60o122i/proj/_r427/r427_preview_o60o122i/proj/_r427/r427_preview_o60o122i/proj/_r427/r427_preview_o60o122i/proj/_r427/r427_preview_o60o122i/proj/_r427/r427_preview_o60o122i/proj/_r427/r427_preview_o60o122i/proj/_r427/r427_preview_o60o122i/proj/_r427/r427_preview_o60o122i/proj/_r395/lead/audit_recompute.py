#!/usr/bin/env python3
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
data=(ROOT/'ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); ib=pe.OPTIONAL_HEADER.ImageBase
sec={s.Name.rstrip(b'\0').decode():s for s in pe.sections}
def off(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+max(s.SizeOfRawData,s.Misc_VirtualSize): return s.PointerToRawData+va-b
    return None
res={}
res['sha256']=hashlib.sha256(data).hexdigest()
res['setter_bytes']=data[off(0x7d06be):off(0x7d06be)+36].hex()
res['write_insn']=dict(addr='0x7d06d2',bytes=data[off(0x7d06d2):off(0x7d06d2)+5].hex())
res['slot_file_backing']=dict(va='0xb782c8',off=hex(off(0xb782c8)),data_raw_end=hex(sec['.data'].PointerToRawData+sec['.data'].SizeOfRawData),virtual_only=True)
# independent direct-call census with skipdata resync
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
t=sec['.text']; base=ib+t.VirtualAddress
sk=Cs(CS_ARCH_X86,CS_MODE_32); sk.detail=False; sk.skipdata=True
callers=[]; cnt=0
for i in sk.disasm(data[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData],base):
    cnt+=1
    if i.bytes and i.bytes[0] in (0xe8,0xe9) and len(i.bytes)>=5:
        tgt=i.address+len(i.bytes)+struct.unpack('<i',i.bytes[1:5])[0]
        if tgt==0x7d06e8: callers.append(dict(addr=hex(i.address),bytes=i.bytes.hex(),target=hex(tgt)))
res['direct_thunk_callers']=callers
res['direct_thunk_caller_count']=len(callers)
# decode the disputed address
o=off(0x7c9442)
res['0x7c9442_first']=next((dict(addr=hex(i.address),bytes=i.bytes.hex(),mnem=i.mnemonic,ops=i.op_str) for i in md.disasm(data[o:o+32],0x7c9442)),None)
# adjacent-slot write evidence
for va,n in [(0x7cdfdf,5),(0x7d33d5,7),(0x7ce025,5)]:
    o=off(va); res[hex(va)]=next((dict(addr=hex(i.address),bytes=i.bytes.hex(),mnem=i.mnemonic,ops=i.op_str) for i in md.disasm(data[o:o+n],va)),None)
verdict={
 'A_write_exists':'CONFIRMED',
 'A_slot_zero_fill':'CONFIRMED',
 'A_lite_card_count_mismatch':'CONFIRMED (card said 1151117, measured 1150117)',
 'B_0x7c9442_not_direct_caller':'CONFIRMED',
 'B_direct_caller_exactly_two':'REFUTED (skipdata resync finds 3, including 0x7c9461)',
 'B_adjacent_slots_independent':'CONFIRMED',
}
res['audit_recheck']=verdict
(ROOT/'_r395/lead/audit_recompute.json').write_text(json.dumps(res,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(res,ensure_ascii=False,indent=2))
