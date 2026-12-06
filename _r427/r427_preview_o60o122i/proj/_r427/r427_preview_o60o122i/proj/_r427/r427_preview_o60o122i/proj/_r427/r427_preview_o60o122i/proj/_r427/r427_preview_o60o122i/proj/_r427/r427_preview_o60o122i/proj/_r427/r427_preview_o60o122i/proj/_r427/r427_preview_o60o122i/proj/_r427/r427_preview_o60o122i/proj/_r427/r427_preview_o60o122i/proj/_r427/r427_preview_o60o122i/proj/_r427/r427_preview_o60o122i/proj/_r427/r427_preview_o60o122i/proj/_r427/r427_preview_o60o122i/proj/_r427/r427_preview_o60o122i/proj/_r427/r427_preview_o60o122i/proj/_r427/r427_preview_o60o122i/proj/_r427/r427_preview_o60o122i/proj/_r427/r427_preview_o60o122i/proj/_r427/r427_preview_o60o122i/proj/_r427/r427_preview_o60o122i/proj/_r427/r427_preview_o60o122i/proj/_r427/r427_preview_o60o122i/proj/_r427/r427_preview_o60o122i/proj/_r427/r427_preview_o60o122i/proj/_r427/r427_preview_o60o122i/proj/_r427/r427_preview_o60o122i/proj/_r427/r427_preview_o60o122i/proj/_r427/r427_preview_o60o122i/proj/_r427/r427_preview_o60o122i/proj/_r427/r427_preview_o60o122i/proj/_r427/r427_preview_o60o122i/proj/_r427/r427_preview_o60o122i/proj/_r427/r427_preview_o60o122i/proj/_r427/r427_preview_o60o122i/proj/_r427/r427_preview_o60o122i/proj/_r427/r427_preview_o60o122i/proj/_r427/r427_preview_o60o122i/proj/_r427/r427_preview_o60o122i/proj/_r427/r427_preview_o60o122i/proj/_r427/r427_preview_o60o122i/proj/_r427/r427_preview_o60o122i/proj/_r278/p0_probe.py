# R278 probe: does capstone 5.0.7 support skipdata=True together with detail=True?
# and what is the reference linear instruction count / byte coverage on .text?
import pefile, time
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S='ra2bench/gamemd.exe'
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
print('text VA %08x raw %x vsz %x rawsz %x'%(TVA,TRAW,TRS,s.SizeOfRawData))
code=D[TRAW:TRAW+TRS]
CH=64*1024
for detail in (False,True):
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True; md.detail=detail
    t0=time.time(); n=0; cov=0; bad=0
    try:
        for off in range(0,len(code),CH):
            blk=code[off:off+CH]; base=TVA+off
            last=None
            for ins in md.disasm(blk,base) if detail else md.disasm_lite(blk,base):
                a=ins.address if detail else ins[0]; sz=ins.size if detail else ins[1]
                n+=1; cov+=sz; last=a+sz
            if last is not None: cov+=0
    except Exception as e:
        print('detail=%s EXC %r'%(detail,e))
    print('detail=%-5s insns=%d bytes_decoded=%d cover=%.2f%% elapsed=%.1fs'%(detail,n,cov,100.0*cov/len(code),time.time()-t0))
    del md
