import pefile, capstone
EXE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
_pe=pefile.PE(EXE, fast_load=True)
_IB=_pe.OPTIONAL_HEADER.ImageBase
_data=open(EXE,'rb').read()
SECS=[]
for s in _pe.sections:
    nm=s.Name.rstrip(b'\0').decode()
    SECS.append((nm, _IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
def sec_of(va):
    for nm,va0,vs,raw,rawsz in SECS:
        if va0<=va<va0+vs: return nm,va0,vs,raw,rawsz
    return None,None,None,None,None
def rd(va,n):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off+n>raw+rawsz or off<raw: return None
    return _data[off:off+n]
def u32(va):
    b=rd(va,4); return None if b is None else int.from_bytes(b,'little')
def u8(va):
    b=rd(va,1); return None if b is None else b[0]
MD=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail=False
def dis(va,n,detail=False):
    b=rd(va,n); out=[]
    m=MD
    if detail:
        m=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); m.detail=True
    for i in m.disasm(b,va):
        out.append(i)
    return out
def txt(va,n,detail=False):
    return [(i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in dis(va,n,detail)]
def in_text(va):
    return 0x401000<=va<0x401000+0x3df38d
