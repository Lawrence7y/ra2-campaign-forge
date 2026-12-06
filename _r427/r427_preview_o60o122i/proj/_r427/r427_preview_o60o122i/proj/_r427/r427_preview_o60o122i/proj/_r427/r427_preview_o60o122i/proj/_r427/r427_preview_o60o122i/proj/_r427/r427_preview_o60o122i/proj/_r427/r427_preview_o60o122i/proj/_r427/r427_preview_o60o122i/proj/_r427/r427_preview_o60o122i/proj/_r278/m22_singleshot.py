# R278: is single-shot skipdata lite deterministic across repeated calls and fresh processes?
import sys,pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); D=open('ra2bench/gamemd.exe','rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRS=s.Misc_VirtualSize
code=D[s.PointerToRawData:s.PointerToRawData+TRS]
def one():
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
    n=0; last=0; sp=[]
    for (a,sz,mn,op) in md.disasm_lite(code,TVA):
        n+=1; last=a+sz; sp.append((a,sz))
    return n,last,len(set(x[0] for x in sp))
res=[one() for _ in range(4)]
print('single-shot skipdata repeats:',res)
