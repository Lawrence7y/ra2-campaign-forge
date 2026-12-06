# x_stop.py -- R277 X: 证实 disasm_lite 线性扫描在第一个坏字节处停止（主会话 R277 与历史轮次的共同测量缺陷）
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll","ra2bench/gamemd.exe"):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
    lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData)
    base=ib+t.VirtualAddress
    last=None; n=0
    for a,sz,mn,ops in md.disasm_lite(d[lo:hi],base):
        last=(a,sz); n+=1
    end=base+(hi-lo)
    print("%-22s .text=%d B  scanned_insns=%d  last_end=%08x  section_end=%08x  covered=%.1f%%"%(
        p,hi-lo,n,last[0]+last[1],end,100.0*((last[0]+last[1])-base)/(end-base)))
    # 用 disasm (with skipdata) 对照，只看计数
