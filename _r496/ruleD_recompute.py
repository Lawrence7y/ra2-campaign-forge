#!/usr/bin/env python3
"""R496 Rule-D independent recompute of both cards' key byte claims. One run, all controls."""
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG
EXE=Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT=Path('/home/t628/projects/ra2-campaign-forge/_r496/ruleD_recompute.json')
data=EXE.read_bytes(); pe=pefile.PE(data=data,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[dict(n=s.Name.rstrip(b'\0').decode('latin1'),va=s.VirtualAddress,vs=s.Misc_VirtualSize,ro=s.PointerToRawData,rs=s.SizeOfRawData) for s in pe.sections]
def off(va):
    r=va-base
    for s in secs:
        if s['va']<=r<s['va']+max(s['vs'],s['rs']): return s['ro']+(r-s['va'])
    return None
def secof(va):
    r=va-base
    for s in secs:
        if s['va']<=r<s['va']+max(s['vs'],s['rs']): return s['n']
    return 'NONE'
def u32(va):
    o=off(va)
    return struct.unpack_from('<I',data,o)[0] if o is not None and o+4<=len(data) else None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
checks=[]; ev={}
def C(n,g,e):
    ok=g==e; checks.append(ok); print(f'{"PASS" if ok else "FAIL"} {n}: {g!r} vs {e!r}')
C('sha',hashlib.sha256(data).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('size',len(data),4825360)

# ---- CARD A: exact writer instructions for 0x8b3d10 ----
# raw byte pattern: c7 05 10 3d 8b 00 <imm32> = mov dword [0x8b3d10], imm32
pat=bytes.fromhex('c705103d8b00')
w=[]
for i in range(len(data)-len(pat)-3):
    if data[i:i+len(pat)]==pat:
        va=base+next(s['va']+(i-s['ro']) for s in secs if s['ro']<=i<s['ro']+s['rs'])
        imm=struct.unpack_from('<I',data,i+6)[0]
        w.append(dict(va=hex(va),bytes=data[i:i+10].hex(),imm=hex(imm)))
ev['cardA_writers_raw']=w
C('cardA_writers_count',len(w),2)
C('cardA_writer_addrs',[x['va'] for x in w],['0x4d076d','0x4d079e'])
C('cardA_writer_imms',[x['imm'] for x in w],['0x7e44f4','0x7e4514'])
# verify with capstone detail decode at each site
decoded=[]
for x in w:
    va=int(x['va'],16); o=off(va)
    il=list(md.disasm(data[o:o+16],va))
    decoded.append(dict(va=x['va'],text=f'{il[0].mnemonic} {il[0].op_str}',size=il[0].size))
ev['cardA_writers_decoded']=decoded
C('cardA_writers_mov_imm',all(d['text'].startswith('mov dword ptr [0x8b3d10], 0x') for d in decoded),True)
C('cardA_writer_imm_not_vtable',all(int(x['imm'],16)!=0x7e8bc0 for x in w),True)
# read site 0x4d0949 and call 0x4d0956
for va,exp in ((0x4d0949,'a1103d8b00'),(0x4d0956,'ff5008')):
    o=off(va); C(f'bytes_{va:#x}',data[o:o+6].hex().startswith(exp),True)
C('writer_section',secof(0x4d076d),'.text')

# ---- CARD B: 0x4d1c04 eax provenance ----
o=off(0x4d1c04); C('cardB_4d1c04_bytes',data[o:o+6].hex(),'ffa0f12c8200')
# decode backward window [0x4d1be0,0x4d1c04+6] from a safe boundary: find last ret before window
start=0x4d1be0
while start>base+0x1000 and data[off(start)]!=0xc3: start-=1
il=list(md.disasm(data[off(start):off(0x4d1c04+6)],start))
window=[dict(addr=hex(i.address),bytes=i.bytes.hex(),text=f'{i.mnemonic} {i.op_str}') for i in il]
ev['cardB_window']=window
# eax writes in window: instructions with mnemonic in mov/lea and first operand reg eax
eax_writes=[x for x in window if any(t in x['text'] for t in ('mov eax,','lea eax,','xor eax,','pop eax'))]
ev['cardB_eax_writes']=eax_writes
C('cardB_eax_last_write_present',len(eax_writes)>0,True)
last=eax_writes[-1] if eax_writes else {}
C('cardB_eax_last_write_is_call_result_or_reg', 'eax' in last.get('text',''),True)
# find E8 calls in the 40 bytes before 0x4d1c04
calls=[]
for i in range(0x4d1c04-40,0x4d1c04):
    if data[off(i)]==0xe8:
        rel=struct.unpack_from('<i',data,off(i)+1)[0]
        calls.append(dict(addr=hex(i),target=hex(i+5+rel)))
ev['cardB_calls_before_jmp']=calls
C('cardB_call_before_jmp_present',len(calls)>0,True)
C('cardB_call_target_4aed70', any(c['target']=='0x4aed70' for c in calls),True)
# data section 0x822cf1
C('cardB_disp_section',secof(0x822cf1),'.data')
t_lo=0x401000; t_hi=0x7df38d
vals=[u32(0x822cf1+4*i) for i in range(32)]
txt=[v for v in vals if v is not None and t_lo<=v<t_hi]
C('cardB_disp_32_text_ptrs',len(txt),0)
# jump table five targets and vtable7
jt=[data[off(0x4d2348+i)] for i in range(5)]
tg=[u32(0x4d2334+4*jt[i]) for i in range(5)]
C('cardB_jump_idx',jt,[0,4,4,4,4])
C('cardB_jump_targets',[hex(x) for x in tg],['0x4d1c4a','0x4d2311','0x4d2311','0x4d2311','0x4d2311'])
vt7=[u32(0x7e8bc0+4*i) for i in range(7)]
C('cardB_vtable7_first',hex(vt7[0]),'0x4d2d10')
C('cardB_intersect_empty',len(set(tg)&set(vt7)),0)
# positive/negative controls
text_s=next(s for s in secs if s['n']=='.text'); tb=data[text_s['ro']:text_s['ro']+text_s['rs']]
e8={}
for i in range(len(tb)-4):
    if tb[i]==0xe8:
        d=t_lo+i+5+struct.unpack_from('<i',tb,i+1)[0]; e8[d]=e8.get(d,0)+1
known=[0x410170,0x4101c0,0x410320,0x410380,0x565730,0x6d2790]
C('positive_ge5',sum(e8.get(k,0)>0 for k in known)>=5,True)
C('negative_deadbeef',e8.get(0xdeadbeef,0),0)

OUT.write_text(json.dumps(ev,indent=2,ensure_ascii=False))
print(f'\nRESULT {sum(checks)}/{len(checks)} PASS')
sys.exit(0 if all(checks) else 1)
