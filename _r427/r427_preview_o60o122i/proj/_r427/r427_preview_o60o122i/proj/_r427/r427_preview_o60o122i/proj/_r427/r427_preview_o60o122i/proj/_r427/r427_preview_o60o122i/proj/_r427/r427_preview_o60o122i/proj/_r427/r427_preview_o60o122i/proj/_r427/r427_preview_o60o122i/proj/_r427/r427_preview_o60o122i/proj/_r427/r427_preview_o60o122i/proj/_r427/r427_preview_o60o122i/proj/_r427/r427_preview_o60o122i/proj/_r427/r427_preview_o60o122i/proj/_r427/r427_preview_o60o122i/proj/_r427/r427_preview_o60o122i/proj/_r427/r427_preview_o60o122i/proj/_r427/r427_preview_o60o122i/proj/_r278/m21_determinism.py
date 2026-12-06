# R278: is the skipdata instruction count deterministic? run identical scans repeatedly.
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); D=open('ra2bench/gamemd.exe','rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=D[TRAW:TRAW+TRS]
def scan(chunk, skip=True, reuse=None):
    md=reuse or Cs(CS_ARCH_X86,CS_MODE_32)
    md.skipdata=skip
    n=0
    if chunk==0:
        for t in md.disasm_lite(code,TVA): n+=1
    else:
        for off in range(0,len(code),chunk):
            for t in md.disasm_lite(code[off:off+chunk],TVA+off): n+=1
    return n
print('same-process repeats, fresh Cs each time:')
for i in range(3):
    print('  run%d 64KB skip=%d'%(i,scan(64*1024)))
print('  run single skip=%d'%scan(0))
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('reused Cs object:')
for i in range(3):
    print('  run%d 64KB skip=%d'%(i,scan(64*1024,True,md)))
print('after a non-skipdata pass on same object:')
print('  noskip single=%d'%scan(0,False,md))
print('  then 64KB skip=%d'%scan(64*1024,True,md))
