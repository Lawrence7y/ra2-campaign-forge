# aa_verdict.py -- R277 AA: 0x727444 定性判据：若它是"目标 RVA"，宿主里必须有东西指向 .detour 的载荷或该地址
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
for p in ("ra2bench/gamemd.exe","ra2bench/game.exe"):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
    lo=t.PointerToRawData; hi=lo+min(t.Misc_VirtualSize,t.SizeOfRawData)
    base=ib+t.VirtualAddress
    tg=[0x727444]
    hit={k:[] for k in tg}; dw={k:0 for k in tg}
    for off in range(lo,hi,0x10000):
        for a,sz,mn,ops in md.disasm_lite(d[off:min(off+0x10000,hi)],base+(off-lo)):
            for k in tg:
                if '%08x'%k in ops: hit[k].append((a,mn,ops))
    for k in tg: dw[k]=d.count(struct.pack('<I',k))
    print("== %s"%p)
    for k in tg:
        print("   %08x : code-refs=%d %s ; raw-dword-count=%d"%(k,len(hit[k]),[(hex(a),m,o) for a,m,o in hit[k][:3]],dw[k]))
    # 计数：宿主对 .detour 节 RVA 的任何引用
    print("   .detour RVA 0x%x in DD? %s"%(pe.sections[-1].VirtualAddress,
        [i for i,dd in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY) if dd.VirtualAddress==pe.sections[-1].VirtualAddress]))
