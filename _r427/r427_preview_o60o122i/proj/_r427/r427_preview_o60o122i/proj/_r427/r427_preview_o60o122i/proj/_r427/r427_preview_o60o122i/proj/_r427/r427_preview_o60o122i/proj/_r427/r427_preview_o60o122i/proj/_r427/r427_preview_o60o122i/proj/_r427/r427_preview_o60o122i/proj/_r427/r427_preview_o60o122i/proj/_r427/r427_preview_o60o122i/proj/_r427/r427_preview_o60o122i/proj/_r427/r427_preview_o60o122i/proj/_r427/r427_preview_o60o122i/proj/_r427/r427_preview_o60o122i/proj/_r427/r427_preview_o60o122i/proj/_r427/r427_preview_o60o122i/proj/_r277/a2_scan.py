# a2_scan.py -- R277 A2: function boundaries, full bodies, callers of the 'Dtr' tag readers
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)

def load(p):
    pe = pefile.PE(p, fast_load=True); d = open(p,'rb').read(); ib = pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize,
           s.PointerToRawData, s.SizeOfRawData, s.Characteristics) for s in pe.sections]
    return pe,d,ib,secs

def vao(secs,va):
    for nm,base,vsz,raw,rsz,ch in secs:
        if base<=va<base+vsz and va-base<rsz: return raw+(va-base)
    return None
def ova(secs,off):
    for nm,base,vsz,raw,rsz,ch in secs:
        if raw<=off<raw+rsz: return base+(off-raw)
    return None
def fstart(d,off,lo):
    i=off
    while i>lo and d[i-1]==0xCC: i-=1
    return i
def dump(d,secs,startva,maxb=0x300):
    off=vao(secs,startva); code=d[off:off+maxb]; n=0
    for ins in md.disasm(code,startva):
        print("    %08x: %-7s %s"%(ins.address,ins.mnemonic,ins.op_str)); n+=1
        if ins.mnemonic=='ret' and n>=4: break
        if n>140: print("    ... (truncated)"); break

for path in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    pe,d,ib,secs=load(path)
    t=[s for s in secs if s[0]=='.text'][0]; tlo,thi=t[3],t[3]+t[4]
    print("#"*80); print("MODULE",path)
    # 1. rank 1: function starts by padding-walk from the four known sites
    sites=[i for i in range(len(d)-4) if d[i:i+4]==struct.pack('<I',0x727444)]
    vq=d.find(b'\x8d\x85')  # placeholder
    for o in sites:
        fs=fstart(d,o-4,tlo)
        print("tag site file %06x  cmp at VA %08x  funcstart VA %08x"%(o,ova(secs,o-3),ova(secs,fs)))
    # 2. locate the VirtualQuery-ish loop / next funcs: scan for FF 15 (call [iat]) preceded by 'push' loops is hard;
    #    instead list all function prologues (55 8B EC) within 0x10025800..0x10026200
    for va in range(ib+0x25800, ib+0x26300, 1):
        off=vao(secs,va)
        if off and d[off]==0x55 and d[off+1]==0x8b and d[off+2]==0xec:
            fs=fstart(d,off,tlo)
            if ova(secs,fs)==va:
                print("\n  == prologue 55 8B EC at VA %08x =="%va); dump(d,secs,va)
