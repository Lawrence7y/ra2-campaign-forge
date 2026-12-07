#!/usr/bin/env python3
"""R497 main-session independent recompute. Byte anchors + structural invariants for both cards."""
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE=Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT=Path('/home/t628/projects/ra2-campaign-forge/_r497/main_recompute.json')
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
    o=off(va); return struct.unpack_from('<I',data,o)[0] if o is not None and o+4<=len(data) else None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
checks=[]; ev={}
def C(n,g,e):
    ok=g==e; checks.append(ok); print(f'{"PASS" if ok else "FAIL"} {n}: {g!r} vs {e!r}')
C('sha',hashlib.sha256(data).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('size',len(data),4825360)
C('ImageBase',hex(base),'0x400000')
C('sections',[s['n'] for s in secs],['.text','.rdata','.data','.rsrc','.detour'])

# ---- Card A anchors ----
for va,exp in ((0x4d1c00,'e86bd1fdff'),(0x4d1c04,'ffa0f12c8200'),(0x4d0956,'ff5008')):
    o=off(va); C(f'bytes_{va:#x}',data[o:o+len(exp)//2].hex(),exp)
# 0x4aed70 first bytes from data
o4=off(0x4aed70); ev['func_4aed70_first16']=data[o4:o4+16].hex(); print('func_4aed70_first16',ev['func_4aed70_first16'])
# 0x822cf1 section + 64 dword text ptr stats
C('disp_section',secof(0x822cf1),'.data')
t_lo=0x401000; t_hi=0x7df38d
vals=[u32(0x822cf1+4*i) for i in range(64)]
txt=[v for v in vals if v is not None and t_lo<=v<t_hi]
ev['disp64_first16']=[hex(v) for v in vals[:16]]
C('disp64_text_ptrs',len(txt),0)
# E8 call 0x4aed70 inbound count via full .text lite scan
text_s=next(s for s in secs if s['n']=='.text'); tb=data[text_s['ro']:text_s['ro']+text_s['rs']]
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
e8in={}
for offs in range(0,len(tb),65536):
    chunk=tb[offs:offs+65536+16]
    for i in mdl.disasm_lite(chunk,t_lo+offs):
        if i[2]=='call' and i[3].startswith('0x'):
            try: t=int(i[3],16)
            except ValueError: continue
            e8in[t]=e8in.get(t,0)+1
C('call_4aed70_inbound_ge1',e8in.get(0x4aed70,0)>=1,True)
ev['call_4aed70_inbound']=e8in.get(0x4aed70,0)
# exact E8 rel32 bytes targeting 0x4aed70
e8_targets=[]
for i in range(len(tb)-4):
    if tb[i]==0xe8:
        rel=struct.unpack_from('<i',tb,i+1)[0]; t=t_lo+i+5+rel
        if t==0x4aed70: e8_targets.append(hex(t_lo+i))
ev['e8_4aed70_sites']=e8_targets
C('e8_4aed70_exact_site_present',len(e8_targets)>0,True)

# ---- Card B anchors ----
C('bytes_0x4d19bd',data[off(0x4d19bd):off(0x4d19bd)+7].hex(),'ff248d34234d00')
idx=[data[off(0x4d2348+i)] for i in range(5)]
jt=[u32(0x4d2334+4*i) for i in range(5)]
vt7=[u32(0x7e8bc0+4*i) for i in range(7)]
ev['jump_index']=idx
ev['jump_targets']=[hex(t) for t in jt]
ev['vtable7']=[hex(t) for t in vt7]
C('jump_targets',[hex(t) for t in jt],['0x4d1c4a','0x4d19c4','0x4d2208','0x4d1ad9','0x4d2311'])
C('vtable7_first',hex(vt7[0]),'0x4d2d10')
C('jt_x_vt7_empty',len(set(jt)&set(vt7)),0)
C('all_jt_in_text',all(secof(t)=='.text' for t in jt),True)
C('all_vt7_in_text',all(secof(t)=='.text' for t in vt7),True)
# decode each target to first ret, bounded
funcs={}
for t in jt+vt7:
    o=off(t); cnt=0; body=[]
    for ins in md.disasm(data[o:o+2048],t):
        body.append(dict(addr=hex(ins.address),bytes=ins.bytes.hex(),text=f'{ins.mnemonic} {ins.op_str}'))
        cnt+=1
        if ins.mnemonic.startswith('ret'): break
        if cnt>=256: break
    funcs[hex(t)]=dict(length=cnt,first=body[0] if body else None,last=body[-1] if body else None,
                       e8=[x['text'] for x in body if x['text'].startswith('call ')])
ev['functions']=funcs
C('12_funcs_decoded',len(funcs),12)
C('all_first_ret_or_capped',all(f['last'] and (f['last']['text'].startswith('ret') or f['length']==256) for f in funcs.values()),True)
C('uncapped_ret_count',sum(1 for f in funcs.values() if f['last'] and f['last']['text'].startswith('ret')),9)
# negative controls: off-by-one and deadbeef anchors
C('neg_4d1c04_plus1',data[off(0x4d1c05):off(0x4d1c05)+6].hex(),'a0f12c820084')
C('neg_4d19bd_plus1',data[off(0x4d19be):off(0x4d19be)+7].hex(),'248d34234d008d')
C('neg_deadbeef_off',off(0xdeadbeef),None)
# positive E8 inbound known functions via raw scan
known=[0x410170,0x565730,0x4d2db0]
C('positive_known_e8',sum(e8in.get(k,0)>0 for k in known)>=2,True)
ev['known_e8']={hex(k):e8in.get(k,0) for k in known}

OUT.write_text(json.dumps(ev,indent=2,ensure_ascii=False))
print(f'\nRESULT {sum(checks)}/{len(checks)} PASS')
sys.exit(0 if all(checks) else 1)
