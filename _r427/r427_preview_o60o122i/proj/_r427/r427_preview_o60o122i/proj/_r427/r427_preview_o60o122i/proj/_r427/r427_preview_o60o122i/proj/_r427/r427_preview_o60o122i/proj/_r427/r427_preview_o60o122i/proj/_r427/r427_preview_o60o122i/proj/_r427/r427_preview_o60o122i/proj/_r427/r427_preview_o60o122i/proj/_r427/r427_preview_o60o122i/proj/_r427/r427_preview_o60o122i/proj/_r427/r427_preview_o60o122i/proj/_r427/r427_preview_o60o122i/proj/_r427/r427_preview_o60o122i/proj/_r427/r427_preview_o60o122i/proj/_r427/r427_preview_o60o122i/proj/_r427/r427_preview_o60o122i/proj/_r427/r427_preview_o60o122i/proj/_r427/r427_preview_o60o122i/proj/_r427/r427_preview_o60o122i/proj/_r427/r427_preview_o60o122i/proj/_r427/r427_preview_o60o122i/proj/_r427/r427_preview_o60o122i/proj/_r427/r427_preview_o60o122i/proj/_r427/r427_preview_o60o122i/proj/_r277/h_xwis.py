# h_xwis.py -- R277 H: xwis counterpart chain, real function starts, whole-tree .detour census
import struct, os, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    return pe,d,ib,secs
def vao(secs,va):
    for nm,b,vsz,raw,rsz in secs:
        if b<=va<b+min(vsz,rsz): return raw+(va-b)
def ova(secs,off):
    for nm,b,vsz,raw,rsz in secs:
        if raw<=off<raw+rsz: return b+(off-raw)
def refs(secs,d,tgts):
    t=[s for s in secs if s[0]=='.text'][0]; lo,hi=t[3],t[3]+min(t[2],t[4]); hit={k:[] for k in tgts}
    for off in range(lo,hi,0x10000):
        chunk=d[off:min(off+0x10000,hi)]; base=ova(secs,off)
        for a,sz,mn,ops in md.disasm_lite(chunk,base):
            for k in tgts:
                if '%08x'%k in ops: hit[k].append((a,mn,ops))
    return hit
for p in ("ra2bench/xwis.dll","ra2bench/XYR.dll"):
    pe,d,ib,secs=load(p)
    print("#"*72); print(p)
    s=d.find(b'.detour'); iva=ova(secs,s)
    hits=refs(secs,d,[iva,0x10025fc0,0x10026000,0x100253e0,0x10025cfa,0x10025c80]+([0x10033c30,0x10033ead] if 'xwis' in p else []))
    for k,v in hits.items(): print("  refs %08x (%d) %s"%(k,len(v),[(hex(a),m,o) for a,m,o in v[:8]]))
    print("  .detour string VA = %08x"%iva)
