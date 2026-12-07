#!/usr/bin/env python3
"""R498 main-session Rule D recompute for card A, including wrong-disp sensitivity control."""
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
    for n,v,vs,ro,rs in secs:
        if v<=r<v+max(vs,rs): return n
    return 'NONE'
tsec=next(s for s in secs if s[0]=='.text'); tb=raw[tsec[3]:tsec[3]+tsec[4]]; tlo=base+tsec[1]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
ch=[]; ev={}
def C(n,got,exp):
    ok=got==exp; ch.append(ok); print('PASS' if ok else 'FAIL',n,repr(got),'vs',repr(exp))
C('sha',hashlib.sha256(raw).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('size',len(raw),4825360)
C('base',hex(base),'0x400000')
C('secs',[s[0] for s in secs],['.text','.rdata','.data','.rsrc','.detour'])
C('anchor_call',raw[off(0x4d1c00):off(0x4d1c00)+5].hex(),'e86bd1fdff')
C('anchor_moffs',raw[off(0x4d1c05):off(0x4d1c05)+6].hex(),'a0f12c820084')
C('flag_byte',raw[off(0x822cf1)],1)
C('flag_section',secof(0x822cf1),'.data')
# exact literal disp32 occurrences in .text
lit=[]
for i in range(len(tb)-3):
    if tb[i:i+4]==b'\xf1\x2c\x82\x00': lit.append(tlo+i)
C('literal_0x822cf1_sites',[hex(x) for x in lit],['0x4d1c06','0x705e16','0x71c30a','0x71c47d'])
# correct-boundary decode at each literal
reads=[]
for h in lit:
    x=next(md.disasm(raw[off(h-1):off(h-1)+8],h-1))
    reads.append((hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str))
C('all_four_are_moffs_reads',all(r[3]=='al, byte ptr [0x822cf1]' and r[2]=='mov' for r in reads),True)
ev['reads']=reads
# E8 rel32 exact sites
e8=[]
for i in range(len(tb)-4):
    if tb[i]==0xe8 and tlo+i+5+struct.unpack_from('<i',tb,i+1)[0]==0x4aed70: e8.append(tlo+i)
C('e8_4aed70_count',len(e8),166)
C('three_known_sites',all(hex(a) in [hex(x) for x in e8] for a in (0x4d1c00,0x71c304,0x71c477)),True)
# post-call sequences and branch targets
targets={}
for a in (0x4d1c00,0x71c304,0x71c477):
    seq=[x for x in md.disasm(raw[off(a):off(a)+40],a)]
    C(f'{a:#x}_call',f'{seq[0].mnemonic} {seq[0].op_str}','call 0x4aed70')
    C(f'{a:#x}_mov',f'{seq[1].mnemonic} {seq[1].op_str}','mov al, byte ptr [0x822cf1]')
    C(f'{a:#x}_test',f'{seq[2].mnemonic} {seq[2].op_str}','test al, al')
    C(f'{a:#x}_je',seq[3].mnemonic,'je')
    targets[a]=seq[3].op_str
C('je_targets',targets,{0x4d1c00:'0x4d2311',0x71c304:'0x71c353',0x71c477:'0x71c4c3'})
# exact function body first ret
body=[]
for x in md.disasm(raw[off(0x4aed70):off(0x4aed70)+2048],0x4aed70):
    body.append(x)
    if x.mnemonic.startswith('ret'): break
C('func_insn_count',len(body),368)
C('func_ret_tail',f'{body[-1].mnemonic} {body[-1].op_str}','ret 0x38')
# wrong-disp sensitivity: 0x822cf2 raw literal, a0 literal, decoded absolute operands
w=b'\xf2\x2c\x82\x00'
rawcnt=sum(1 for i in range(len(tb)-3) if tb[i:i+4]==w)
a0cnt=sum(1 for i in range(len(tb)-4) if tb[i:i+5]==b'\xa0'+w)
# decode via 64KB lite, then detail around raw hits, count absolute operand == 0x822cf2
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False
dec=0; samples=[]
for hstart in range(0,len(tb),65536):
    chunk=tb[hstart:hstart+65536]
    for ins in mdl.disasm_lite(chunk,tlo+hstart):
        pass
for i in range(len(tb)-3):
    if tb[i:i+4]!=w: continue
    va=tlo+i
    for back in (1,2,3,4,5,6,7):
        s=i-back
        if s<0: continue
        x=list(md.disasm(tb[s:s+16],tlo+s,count=1))
        if not x: continue
        z=x[0]
        if z.address+len(z.bytes)>va and z.disp==0x822cf2 and len(z.operands)>0 and z.operands[0].type==3:
            dec+=1
            if len(samples)<5: samples.append(f'{z.address:#x}:{z.mnemonic} {z.op_str}')
C('wrong_disp_raw_count',rawcnt,41)
C('wrong_disp_a0_literal_count',a0cnt,6)
C('wrong_disp_decoded_abs_count',dec,37)
ev['wrong_disp_samples']=samples
# deadbeef absent
C('deadbeef_absent',sum(1 for i in range(len(tb)-3) if tb[i:i+4]==b'\xef\xbe\xad\xde'),0)
# flag 64-dword text pointer count
vals=[struct.unpack_from('<I',raw,off(0x822cf1+4*i))[0] for i in range(64)]
C('flag64_text_ptr_count',sum(1 for v in vals if tlo<=v<tlo+tsec[2]),0)
ev['flag_win32']=raw[off(0x822cf1):off(0x822cf1)+32].hex()
Path('_r498/ruleD_recompute_A.json').write_text(json.dumps(dict(checks=ch,evidence=ev),ensure_ascii=False,indent=2))
print('TOTAL',sum(ch),'/',len(ch))
