# y_skipdata.py -- R277 Y: 开启 skipdata 重做全段扫描（修正主会话测量缺陷），并复查宿主是否引用 .detour
import struct, pefile, time
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def load(p):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
    return pe,d,ib,t
def sweep(p,tgts,CH=0x10000,lim=None):
    pe,d,ib,t=load(p)
    lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData)
    if lim and hi-lo>lim: hi=lo+lim
    base0=ib+t.VirtualAddress
    hit={k:[] for k in tgts}; n=0; cover=0
    for off in range(lo,hi,CH):
        blk=d[off:min(off+CH,hi)]
        for a,sz,mn,ops in md.disasm_lite(blk,base0+(off-lo)):
            n+=1
            for k in tgts:
                if '%08x'%k in ops: hit[k].append((a,mn,ops))
        cover+=len(blk)
    return n,cover,hi-lo,hit
t0=time.time()
tasks=[
 ("ra2bench/gamemd.exe",[0x793000,0x7955c0,0x727444,0x80f0e0]),
 ("ra2bench/game.exe",[0x743000,0x745570,0x80f0e0]),
 ("ra2bench/XYR.dll",[0x1000bb90,0x10025fc0,0x10025c80]),
 ("ra2bench/xwis.dll",[0x10033ce0,0x10033c30]),
]
for p,tg in tasks:
    n,cov,tot,hit=sweep(p,tg)
    print("== %s  insns=%d  bytes_scanned=%d/%d (%.1f%%)"%(p,n,cov,tot,100.0*cov/tot))
    for k in tg:
        print("   refs %08x = %d %s"%(k,len(hit[k]),[(hex(a),m,o) for a,m,o in hit[k][:5]]))
print("elapsed %.1fs"%(time.time()-t0))
