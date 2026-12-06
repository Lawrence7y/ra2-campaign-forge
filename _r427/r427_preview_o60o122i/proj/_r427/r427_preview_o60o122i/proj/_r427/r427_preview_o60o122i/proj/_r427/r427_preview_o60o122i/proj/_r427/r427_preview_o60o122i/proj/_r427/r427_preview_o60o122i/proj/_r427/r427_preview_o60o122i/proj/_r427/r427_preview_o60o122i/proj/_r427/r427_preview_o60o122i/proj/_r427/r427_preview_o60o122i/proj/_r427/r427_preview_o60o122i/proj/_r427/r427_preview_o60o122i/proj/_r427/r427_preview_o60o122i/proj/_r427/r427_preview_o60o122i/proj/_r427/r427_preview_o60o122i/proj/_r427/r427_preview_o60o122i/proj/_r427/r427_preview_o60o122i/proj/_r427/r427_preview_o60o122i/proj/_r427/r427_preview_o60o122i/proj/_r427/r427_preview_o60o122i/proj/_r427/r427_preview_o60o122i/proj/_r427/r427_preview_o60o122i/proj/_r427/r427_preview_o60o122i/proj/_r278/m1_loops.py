# R278 main: three scan-loop forms that history actually used, on .text, measuring
# instruction count, decoded-byte coverage, and stop/resync behaviour.
# Positive control: full-coverage reference (skipdata=True) measured in p0 = 1392706 insns / 100%.
import pefile, time
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S='ra2bench/gamemd.exe'
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=D[TRAW:TRAW+TRS]; N=len(code)
def cov_span(spans):           # union of [start,end) decoded ranges
    spans.sort(); tot=0; ce=-1
    for a,b in spans:
        if b<=ce: continue
        tot+= b-max(a,ce); ce=b
    return tot

# form A: single-shot disasm_lite, skipdata=False (what R273/R274 style "full segment scan" did)
md=Cs(CS_ARCH_X86,CS_MODE_32)
t0=time.time(); n=0; cov=0; last=None
for (a,sz,mn,op) in md.disasm_lite(code,TVA):
    n+=1; cov+=sz; last=a+sz
print('A single-shot lite skipdata=False: insns=%d cov_bytes=%d cover=%.2f%% last=%s elapsed=%.1fs'%(
    n,cov,100.0*cov/N, hex(last) if last else None, time.time()-t0))

# form B: 64KB chunked lite, skipdata=False (what a naive chunked scan does)
md=Cs(CS_ARCH_X86,CS_MODE_32)
t0=time.time(); n=0; sp=[]; stops=[]
for off in range(0,N,65536):
    blk=code[off:off+65536]; base=TVA+off; got=False
    for (a,sz,mn,op) in md.disasm_lite(blk,base):
        got=True; n+=1; sp.append((a,a+sz))
    if not got or (sp and sp[-1][1] < base+len(blk)): stops.append(hex(base))
print('B 64KB chunked lite skipdata=False: insns=%d cov_union=%d cover=%.2f%% truncated_chunks=%d/%d elapsed=%.1fs'%(
    n,cov_span(sp),100.0*cov_span(sp)/N,len(stops),len(range(0,N,65536)),time.time()-t0))

# form C: exactly R272 m15 shape -- window 0x10000, detail=True, no skipdata, pos+=1 when no insn
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
t0=time.time(); n=0; sp=[]; pos=TVA; resync=0
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got=False; last=None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1; sp.append((ins.address,last))
    if not got: pos+=1; resync+=1
    else: pos=last
c=cov_span(sp)
print('C R272 m15 loop (detail, resync +1): insns=%d cov_union=%d cover=%.2f%% resync_steps=%d elapsed=%.1fs'%(
    n,c,100.0*c/N,resync,time.time()-t0))
