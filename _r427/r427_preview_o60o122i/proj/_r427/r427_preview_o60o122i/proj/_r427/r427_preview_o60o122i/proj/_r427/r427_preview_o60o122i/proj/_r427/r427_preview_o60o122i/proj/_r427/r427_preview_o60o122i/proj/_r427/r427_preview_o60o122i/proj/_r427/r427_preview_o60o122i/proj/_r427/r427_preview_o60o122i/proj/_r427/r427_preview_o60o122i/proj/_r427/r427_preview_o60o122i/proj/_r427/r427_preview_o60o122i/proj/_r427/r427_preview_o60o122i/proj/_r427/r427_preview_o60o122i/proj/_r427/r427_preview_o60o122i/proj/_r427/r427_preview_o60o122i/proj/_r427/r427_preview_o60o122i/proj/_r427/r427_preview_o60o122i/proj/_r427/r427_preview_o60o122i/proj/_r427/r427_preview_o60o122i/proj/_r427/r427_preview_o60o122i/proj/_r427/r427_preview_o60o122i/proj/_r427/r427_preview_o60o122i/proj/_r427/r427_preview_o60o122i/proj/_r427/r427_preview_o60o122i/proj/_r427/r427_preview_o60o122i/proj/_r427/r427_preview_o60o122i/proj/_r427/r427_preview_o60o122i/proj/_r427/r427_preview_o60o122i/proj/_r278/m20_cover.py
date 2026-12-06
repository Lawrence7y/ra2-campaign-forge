# R278: why do skipdata counts differ by chunk size? Determine the authoritative full-coverage
# convention and the true byte coverage for each.
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); D=open('ra2bench/gamemd.exe','rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=D[TRAW:TRAW+TRS]; N=len(code)
def union(sp):
    sp.sort(); tot=0; ce=-1
    for a,b in sp:
        if b<=ce: continue
        tot+=b-max(a,ce); ce=b
    return tot
for chunk in (0,64*1024,0x10000,4096):
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
    sp=[]; n=0
    if chunk==0:
        for (a,sz,mn,op) in md.disasm_lite(code,TVA): n+=1; sp.append((a,a+sz))
    else:
        for off in range(0,N,chunk):
            for (a,sz,mn,op) in md.disasm_lite(code[off:off+chunk],TVA+off): n+=1; sp.append((a,a+sz))
    u=union(sp); print('chunk=%-7s insns=%d union_bytes=%d cover=%.3f%% overlap_bytes=%d'%(
        chunk if chunk else 'single',n,u,100.0*u/N,sum(b-a for a,b in sp)-u))
# where do the extra instructions come from? compare per-address sets
def aset(chunk):
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
    r={}
    if chunk==0:
        for (a,sz,mn,op) in md.disasm_lite(code,TVA): r[a]=(sz,mn)
    else:
        for off in range(0,N,chunk):
            for (a,sz,mn,op) in md.disasm_lite(code[off:off+chunk],TVA+off): r[a]=(sz,mn)
    return r
A=aset(0); B=aset(64*1024)
print('single=%d chunk64k=%d common=%d only_single=%d only_chunk=%d'%(len(A),len(B),len(set(A)&set(B)),len(set(A)-set(B)),len(set(B)-set(A))))
only=sorted(set(A)-set(B))[:5]
print('only-single samples:',[(hex(a),A[a]) for a in only])
only2=sorted(set(B)-set(A))[:5]
print('only-chunk samples:',[(hex(a),B[a]) for a in only2])
