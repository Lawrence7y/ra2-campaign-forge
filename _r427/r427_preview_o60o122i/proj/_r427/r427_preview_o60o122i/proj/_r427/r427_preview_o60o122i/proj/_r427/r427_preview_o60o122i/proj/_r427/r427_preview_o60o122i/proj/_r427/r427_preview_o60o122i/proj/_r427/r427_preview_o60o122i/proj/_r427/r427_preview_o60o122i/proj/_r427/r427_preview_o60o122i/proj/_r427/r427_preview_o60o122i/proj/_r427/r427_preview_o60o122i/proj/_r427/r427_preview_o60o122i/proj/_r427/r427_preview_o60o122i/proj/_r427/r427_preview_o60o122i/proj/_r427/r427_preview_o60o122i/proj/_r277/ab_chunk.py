# ab_chunk.py -- R277 AB: 量化历史"64KB 分块 disasm_lite"的实际覆盖率（每块在首个坏字节处截断）
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for p in ("ra2bench/gamemd.exe","ra2bench/XYR.dll"):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
    lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData); base=ib+t.VirtualAddress
    CH=0x10000; n=0; covered=0; trunc=0
    for off in range(lo,hi,CH):
        blk=d[off:min(off+CH,hi)]; last=None
        for a,sz,mn,ops in md.disasm_lite(blk,base+(off-lo)):
            n+=1; last=(a,sz)
        end=last[0]+last[1]-base-(off-lo) if last else 0
        covered+=end
        if end<len(blk): trunc+=1
    tot=hi-lo
    print("%-22s chunks=%d truncated=%d  byte_coverage=%d/%d (%.1f%%)  insns=%d"%(
        p,len(range(lo,hi,CH)),trunc,covered,tot,100.0*covered/tot,n))
