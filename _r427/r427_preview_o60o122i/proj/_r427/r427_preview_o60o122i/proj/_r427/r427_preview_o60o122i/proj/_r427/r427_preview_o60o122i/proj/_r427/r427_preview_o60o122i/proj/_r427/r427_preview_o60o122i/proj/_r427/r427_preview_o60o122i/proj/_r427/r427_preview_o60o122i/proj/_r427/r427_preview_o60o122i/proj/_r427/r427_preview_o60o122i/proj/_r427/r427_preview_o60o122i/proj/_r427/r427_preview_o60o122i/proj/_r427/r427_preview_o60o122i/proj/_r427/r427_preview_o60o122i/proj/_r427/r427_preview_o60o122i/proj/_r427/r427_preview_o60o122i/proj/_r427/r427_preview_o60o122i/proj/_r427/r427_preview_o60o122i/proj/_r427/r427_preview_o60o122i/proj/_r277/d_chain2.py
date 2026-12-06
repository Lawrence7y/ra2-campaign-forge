# d_chain2.py -- R277 D: upward callers of the .detour consumer chain + helper identity + xwis blob
import re,pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    return pe,d,ib,secs
def ova(secs,off):
    for nm,b,vsz,raw,rsz in secs:
        if raw<=off<raw+rsz: return b+(off-raw)
    return None
def refs(secs,d,tgt):
    t=[s for s in secs if s[0]=='.text'][0]; lo,hi=t[3],t[3]+min(t[2],t[4])
    out=[]; CH=0x10000
    for off in range(lo,hi,CH):
        chunk=d[off:min(off+CH,hi)]; base=ova(secs,off)
        for a,sz,mn,ops in md.disasm_lite(chunk,base):
            if '%08x'%tgt in ops: out.append((a,mn,ops))
    return out
def dump(p,a,b):
    pe,d,ib,secs=load(p)
    o=None
    for nm,s,b0,vsz,raw,rsz in [(s[0],s[0],s[1],s[2],s[3],s[4]) for s in secs]:
        if b0<=a<b0+min(vsz,rsz): o=raw+(a-b0)
    print("\n--- %08x..%08x (%s) ---"%(a,b,p))
    for i in md.disasm(d[o:o+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe,d,ib,secs=load(p)
    print("#"*70); print(p)
    for t in (0x10025fc0,0x10025f70,0x10025b30,0x1002b680,0x1003f3c8):
        r=refs(secs,d,t); print("  refs %08x = %d %s"%(t,len(r),[(hex(a),mn,o) for a,mn,o in r[:8]]))
    if p.endswith('XYR.dll'):
        dump(p,0x1002b680,0x1002b6c0)
        # TLS callback / DllMain region from R273 notes
        dump(p,0x10029060,0x100290a0)
