#!/usr/bin/env python3
"""R497 main-session correction: prove 0x822cf1 literals are absolute mov al,[moffs], not [eax+disp] field access."""
import hashlib,json,struct,sys
from pathlib import Path
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
EXE=Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT=Path('/home/t628/projects/ra2-campaign-forge/_r497/correction_recompute.json')
data=EXE.read_bytes(); pe=pefile.PE(data=data,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[dict(n=s.Name.rstrip(b'\0').decode('latin1'),va=s.VirtualAddress,vs=s.Misc_VirtualSize,ro=s.PointerToRawData,rs=s.SizeOfRawData) for s in pe.sections]
def off(va):
 r=va-base
 for s in secs:
  if s['va']<=r<s['va']+max(s['vs'],s['rs']): return s['ro']+(r-s['va'])
def u32(va): return struct.unpack_from('<I',data,off(va))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
checks=[]; ev={}
def C(n,g,e):
 ok=g==e; checks.append(ok); print(f'{"PASS" if ok else "FAIL"} {n}: {g!r} vs {e!r}')
C('sha',hashlib.sha256(data).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
# authoritative decode: start at fixed-length call/jcc instruction immediately preceding each literal
# (0x4d1c00 E8 len5; 0x705e0f 0F84 len6; 0x71c304 E8 len5; 0x71c477 E8 len5)
pre=[(0x4d1c00,0x4d1c05),(0x705e0f,0x705e15),(0x71c304,0x71c309),(0x71c477,0x71c47c)]
FOLLOW_N=12
dec={}
for start,lit in pre:
 o=off(start); il=list(md.disasm(data[o:o+64],start))
 ins={hex(x.address):dict(bytes=x.bytes.hex(),text=f'{x.mnemonic} {x.op_str}',size=x.size) for x in il}
 lead=ins[hex(start)]; mov=ins[hex(lit)]
 dec[hex(lit)]=dict(lead=lead,mov=mov,follow=[v['text'] for k,v in ins.items() if int(k,16)>lit][:FOLLOW_N])
 C(f'lead_{lit:#x}_spans_to_literal',start+lead['size']==lit,True)
 C(f'mov_{lit:#x}_text',mov['text'],'mov al, byte ptr [0x822cf1]')
 C(f'mov_{lit:#x}_bytes',mov['bytes'],'a0f12c8200')
 C(f'mov_{lit:#x}_size',mov['size'],5)
ev['authoritative_decodes']=dec
# raw pattern counts
t_lo=0x401000; tb=data[0x1000:0x1000+0x3e0000]
C('raw_a0f12c8200_count',tb.count(bytes.fromhex('a0f12c8200')),4)
C('raw_ffa0f12c8200_count',tb.count(bytes.fromhex('ffa0f12c8200')),3)
# E8/Jcc rel32 last byte explains all 4 phantom ff a0 patterns
phantom=[0x4d1c04,0x705e14,0x71c308,0x71c47b]
exam=[]
for p in phantom:
 o=off(p); standalone=list(md.disasm(data[o:o+8],p))[0]
 exam.append(dict(phantom=hex(p),standalone=f'{standalone.mnemonic} {standalone.op_str}',is_reachable_instruction_start=False))
C('all_phantom_standalone_ff_a0',all(x['standalone'].startswith('jmp dword ptr [eax') or x['standalone'].startswith('add byte ptr') for x in exam),True)
ev['phantom_decodes']=exam
# byte value and no .text pointers in window
C('flag_byte_at_0x822cf1',data[off(0x822cf1)],1)
vals=[u32(0x822cf1+4*i) for i in range(64)]
C('disp64_text_ptrs',sum(1 for v in vals if t_lo<=v<t_lo+0x3df38d),0)
# semantic consequence: three branches test al, one copies it to stack then calls [edx+0x68]
C('three_test_al_after_mov',sum(1 for lit in (0x4d1c05,0x71c309,0x71c47c) if dec[hex(lit)]['follow'] and dec[hex(lit)]['follow'][0]=='test al, al'),3)
C('one_stack_copy_after_mov','mov byte ptr [esp + 0x1b], al' in dec['0x705e15']['follow'],True)
# E8 inbound to 4aed70 unchanged
e8=sum(1 for i in range(len(tb)-4) if tb[i]==0xe8 and t_lo+i+5+struct.unpack_from('<i',tb,i+1)[0]==0x4aed70)
C('e8_4aed70',e8,166)
OUT.write_text(json.dumps(ev,indent=2,ensure_ascii=False))
print(f'\nRESULT {sum(checks)}/{len(checks)} PASS')
sys.exit(0 if all(checks) else 1)
