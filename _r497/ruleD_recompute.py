#!/usr/bin/env python3
"""R497 Rule-D independent recompute of both subagents' key numeric claims. One run, all controls."""
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE=Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT=Path('/home/t628/projects/ra2-campaign-forge/_r497/ruleD_recompute.json')
data=EXE.read_bytes(); pe=pefile.PE(data=data,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[dict(n=s.Name.rstrip(b'\0').decode('latin1'),va=s.VirtualAddress,vs=s.Misc_VirtualSize,ro=s.PointerToRawData,rs=s.SizeOfRawData) for s in pe.sections]
def off(va):
    r=va-base
    for s in secs:
        if s['va']<=r<s['va']+max(s['vs'],s['rs']): return s['ro']+(r-s['va'])
    return None
def u32(va):
    o=off(va); return struct.unpack_from('<I',data,o)[0] if o is not None and o+4<=len(data) else None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
checks=[]; ev={}
def C(n,g,e):
    ok=g==e; checks.append(ok); print(f'{"PASS" if ok else "FAIL"} {n}: {g!r} vs {e!r}')
C('sha',hashlib.sha256(data).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# full .text raw E8 scan, independent of both agents
text_s=next(s for s in secs if s['n']=='.text'); tb=data[text_s['ro']:text_s['ro']+text_s['rs']]
t_lo=base+text_s['va']
e8sites={}
for i in range(len(tb)-4):
    if tb[i]==0xe8:
        t=t_lo+i+5+struct.unpack_from('<i',tb,i+1)[0]
        e8sites[t]=e8sites.get(t,0)+1
ev['e8_410170']=e8sites.get(0x410170,0)
ev['e8_565730']=e8sites.get(0x565730,0)
ev['e8_4aed70']=e8sites.get(0x4aed70,0)
C('cardA_E8_410170',ev['e8_410170'],48)
C('cardA_E8_565730',ev['e8_565730'],435)
C('cardA_E8_4aed70_count_166',ev['e8_4aed70'],166)

# disp32=0x822cf1 literal references in .text: raw little-endian f1 2c 82 00
pat=bytes.fromhex('f12c8200')
lits=[]
for i in range(len(tb)-4):
    if tb[i:i+4]==pat:
        va=t_lo+i
        # detail decode at this address and at va-1,va-2 to find instruction start
        candidates=[]
        for d in (0,1,2,3,4,5):
            s=va-d
            if s<t_lo: continue
            il=list(md.disasm(data[off(s):off(s)+12],s))
            if il and any(x.address<=va< x.address+x.size for x in il):
                for x in il:
                    if x.address<=va<x.address+x.size:
                        candidates.append(dict(start=hex(x.address),modrm=hex(x.bytes[0]),text=f'{x.mnemonic} {x.op_str}',bytes=x.bytes.hex()))
                break
        lits.append(dict(literal_va=hex(va),cands=candidates[:2]))
ev['disp_literals']=lits
C('cardA_disp_literal_count',len(lits),4)
# unique starts among candidates should be the 4 agent-reported starts (some literal offsets fall mid-insn)
starts=set()
for l in lits:
    for c in l['cands']: starts.add(int(c['start'],16))
# Correction: standalone decode at 0x4d1c04 yields ff a0 (jmp [eax+disp]) but that byte
# is the last rel32 byte of the E8 at 0x4d1c00. Linear decode gives the real instruction mov al,[0x822cf1] at 0x4d1c05.
real_starts={0x4d1c05,0x705e15,0x71c309,0x71c47c}
C('cardA_disp_literal_offsets_detected',all(s+1 in starts for s in real_starts),True)
real_ins={}
for va in sorted(real_starts):
    il=list(md.disasm(data[off(va):off(va)+8],va))
    real_ins[hex(va)]=dict(bytes=il[0].bytes.hex(),text=f'{il[0].mnemonic} {il[0].op_str}')
ev['cardA_real_ins']=real_ins
C('cardA_all_mov_al_abs',all(v['text']=='mov al, byte ptr [0x822cf1]' for v in real_ins.values()),True)
# overlap artifact proof: standalone ff a0 jmp at 0x4d1c04 vs linear call+mov from 0x4d1c00
ov=list(md.disasm(data[off(0x4d1c04):off(0x4d1c04)+8],0x4d1c04))[0]
lin=list(md.disasm(data[off(0x4d1c00):off(0x4d1c00)+16],0x4d1c00))
ev['overlap']={'standalone_4d1c04':f'{ov.mnemonic} {ov.op_str}','linear_4d1c00':[f'{x.mnemonic} {x.op_str}' for x in lin[:2]]}
C('cardA_overlap_artifact_proven',ev['overlap']['standalone_4d1c04'].startswith('jmp') and ev['overlap']['linear_4d1c00'][0].startswith('call') and ev['overlap']['linear_4d1c00'][1].startswith('mov al,'),True)

# 64 dword window at 0x822cf1: zero .text pointers
vals=[u32(0x822cf1+4*i) for i in range(64)]
txt=[v for v in vals if v is not None and t_lo<=v<t_lo+0x3df38d]
C('cardA_disp64_text_ptrs',len(txt),0)

# function body lengths to first ret (bytes), <=512 instructions
def body_len(va):
    o=off(va); cnt=0; last_end=va
    for ins in md.disasm(data[o:o+8192],va):
        cnt+=1; last_end=ins.address+ins.size
        if ins.mnemonic.startswith('ret'): return last_end-va,cnt,True
        if cnt>=512: return last_end-va,cnt,False
    return last_end-va,cnt,False
jt=[0x4d1c4a,0x4d19c4,0x4d2208,0x4d1ad9,0x4d2311]
vt7=[u32(0x7e8bc0+4*i) for i in range(7)]
jl=[]
for t in jt:
    L,n,ok=body_len(t); jl.append(L)
vl=[]
for t in vt7:
    L,n,ok=body_len(t); vl.append(L)
ev['jt_body_lengths']=jl; ev['vt7_body_lengths']=vl
C('cardB_jt_lengths',jl,[1751,1742,298,1726,33])
C('cardB_vt7_lengths',vl,[73,73,130,39,20,12,41])
C('cardB_vt7_len_bounds',all(5<=L<=130 for L in vl),True)

# E8 inbound for 12 targets and helper via lite scan (raw E8 also checked above)
mdl=Cs(CS_ARCH_X86,CS_MODE_32)
e8lite={}
for offs in range(0,len(tb),65536):
    chunk=tb[offs:offs+65536+16]
    for a,sz,m,o in mdl.disasm_lite(chunk,t_lo+offs):
        if m=='call' and o.startswith('0x'):
            t=int(o,16); e8lite[t]=e8lite.get(t,0)+1
for t in jt+vt7:
    C(f'cardB_e8_inbound_{t:#x}',e8lite.get(t,0)+e8sites.get(t,0),0)
C('cardB_helper_e8_inbound',e8sites.get(0x4d2db0,0),5)
# prologue first-4-byte sets disjoint
pro_j={data[off(t):off(t)+4].hex() for t in jt}
pro_v={data[off(t):off(t)+4].hex() for t in vt7}
ev['prologues_jt']=sorted(pro_j); ev['prologues_vt7']=sorted(pro_v)
C('cardB_prologue_disjoint',len(pro_j&pro_v),0)
C('cardB_target_sets_disjoint',len(set(jt)&set(vt7)),0)
# negative controls
C('neg_4d1c00_plus1',data[off(0x4d1c01):off(0x4d1c01)+5].hex(),'6bd1fdffa0')
C('neg_4d19bd_plus1',data[off(0x4d19be):off(0x4d19be)+7].hex(),'248d34234d008d')
C('neg_deadbeef_e8',e8sites.get(0xdeadbeef,0),0)

OUT.write_text(json.dumps(ev,indent=2,ensure_ascii=False))
print(f'\nRESULT {sum(checks)}/{len(checks)} PASS')
sys.exit(0 if all(checks) else 1)
