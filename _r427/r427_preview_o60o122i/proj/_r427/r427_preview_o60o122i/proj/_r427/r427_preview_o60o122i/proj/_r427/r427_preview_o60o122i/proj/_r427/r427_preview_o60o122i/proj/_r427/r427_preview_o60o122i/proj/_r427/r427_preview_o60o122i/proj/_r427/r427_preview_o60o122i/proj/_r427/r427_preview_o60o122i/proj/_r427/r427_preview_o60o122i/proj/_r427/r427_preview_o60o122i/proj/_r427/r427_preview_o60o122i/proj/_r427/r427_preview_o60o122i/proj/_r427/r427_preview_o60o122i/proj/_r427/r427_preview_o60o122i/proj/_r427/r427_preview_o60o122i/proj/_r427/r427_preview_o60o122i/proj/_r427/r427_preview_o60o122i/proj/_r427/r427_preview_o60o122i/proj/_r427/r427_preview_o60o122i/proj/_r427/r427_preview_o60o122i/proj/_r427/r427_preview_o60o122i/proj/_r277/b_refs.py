# b_refs.py -- R277 B: callers of the tag accessors + references to the ".detour" string, chunked disasm_lite (OOM-safe)
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)          # lite: no detail
PE = {}
def load(p):
    pe = pefile.PE(p, fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize,
           s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    PE[p]=(pe,d,ib,secs); return pe,d,ib,secs
def vao(secs,va):
    for nm,base,vsz,raw,rsz in secs:
        if base<=va<base+min(vsz,rsz): return raw+(va-base)
    return None
def ova(secs,off):
    for nm,base,vsz,raw,rsz in secs:
        if raw<=off<raw+rsz: return base+(off-raw)
    return None
def scan(p, targets, maxlen=0x60000):
    pe,d,ib,secs=load(p)
    t=[s for s in secs if s[0]=='.text'][0]
    lo,hi=t[3],t[3]+min(t[2],t[4])
    hits={k:[] for k in targets}; n=0
    CH=0x10000
    for off in range(lo,hi-elow,CH) if False else range(lo,hi,CH):
        chunk=d[off:min(off+CH,hi)]
        base=ova(secs,off)
        for ins in md.disasm_lite(chunk, base):
            n+=1
            addr,size,mn,ops=ins
            for k in targets:
                if ('%08x'%k) in ops:
                    hits[k].append((addr,mn,ops))
    return n,hits
elow=0
if __name__=='__main__':
    targets=[0x10025c80,0x10025a7f,0x10025910,0x1003f3e8]
    for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
        n,h=scan(p,targets)
        print("="*70); print(p,"linear insns=",n)
        for k in targets:
            print("  refs to %08x : %d"%(k,len(h[k])))
            for a,mn,ops in h[k][:24]:
                print("     %08x  %-6s %s"%(a,mn,ops))
