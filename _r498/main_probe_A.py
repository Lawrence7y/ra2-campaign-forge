#!/usr/bin/env python3
"""R498 main-session independent probe for card A claims. One pass, bounded, no whole-.text detail."""
import hashlib,json,struct
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes(); pe=pefile.PE(data=raw,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off(va):
    r=va-base
    for n,v,vs,ro,rs in secs:
        if v<=r<v+max(vs,rs): return ro+r-v
def secof(va):
    r=va-base
    for n,v,vs,rs,ro in []: pass
    for n,v,vs,ro,rs in secs:
        if v<=r<v+max(vs,rs): return n
    return 'NONE'
D=struct.pack('<I',0x822cf1)
# exact E8 rel32 sites targeting 0x4aed70
tsec=next(s for s in secs if s[0]=='.text'); tb=raw[tsec[3]:tsec[3]+tsec[4]]; tlo=base+tsec[1]
e8=[]
for i in range(len(tb)-4):
    if tb[i]==0xe8 and tlo+i+5+struct.unpack_from('<i',tb,i+1)[0]==0x4aed70: e8.append(tlo+i)
# literal disp32 occurrences across .text
hits=[]
for i in range(len(tb)-3):
    if tb[i:i+4]==D: hits.append(tlo+i)
# decode around each disp32 hit from plausible starts (walk back 1..16 bytes, subject to instruction boundary from nearby known anchor)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
ctx=[]
for h in hits:
    for back in range(1,17):
        s=h-back
        if s<tlo: continue
        ins=list(md.disasm(raw[off(s):off(s)+24],s,count=1))
        if not ins: continue
        x=ins[0]
        if x.address+len(x.bytes)>h:
            ctx.append(dict(hit=hex(h),start=hex(x.address),bytes=x.bytes.hex(),mnem=x.mnemonic,ops=x.op_str,disp_exact=(x.disp==0x822cf1 )))
            break
# decode the three call sites forward
calls=[]
for a in (0x4d1c00,0x71c304,0x71c477):
    seq=[]
    for x in md.disasm(raw[off(a):off(a)+64],a):
        seq.append(f'{x.mnemonic} {x.op_str}')
        if len(seq)>=12: break
    calls.append(dict(va=hex(a),seq=seq))
# 0x4aed70 body
body=[]
for x in md.disasm(raw[off(0x4aed70):off(0x4aed70)+2048],0x4aed70):
    body.append(x)
    if x.mnemonic.startswith('ret') or len(body)>=512: break
# flag byte and neighbors
flag=raw[off(0x822cf1)]; win=raw[off(0x822cf1):off(0x822cf1)+32].hex()
txtptr=sum(1 for i in range(64) if (lambda o:o+4<=len(raw) and tlo<=struct.unpack_from('<I',raw,o)[0]<tlo+tsec[2])(off(0x822cf1+4*i)))
res=dict(sha=hashlib.sha256(raw).hexdigest(),size=len(raw),base=hex(base),
         anchor_call=raw[off(0x4d1c00):off(0x4d1c00)+5].hex(),
         anchor_moffs=raw[off(0x4d1c05):off(0x4d1c05)+6].hex(),
         e8_sites=len(e8),e8_sites_sample=[hex(x) for x in e8[:8]],
         literal_total=len(hits),literal_sample=[hex(x) for x in hits[:40]],
         contexts=ctx,calls=calls,
         func_len=len(body),func_first=[f'{x.mnemonic} {x.op_str}' for x in body[:8]],
         func_last=[f'{x.mnemonic} {x.op_str}' for x in body[-8:]],
         flag=flag,win32=win,txtptr64=txtptr,section=secof(0x822cf1))
Path('_r498/main_probe_A.json').write_text(json.dumps(res,ensure_ascii=False,indent=2))
print(json.dumps(res,ensure_ascii=False,indent=2)[:12000])
