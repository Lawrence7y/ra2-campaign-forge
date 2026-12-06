import pefile
PE = r'ra2bench/gamemd.exe'
pe = pefile.PE(PE, fast_load=True)
DATA = pe.__data__
IMAGEBASE = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append((s.Name.rstrip(b'\x00').decode(), s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
def va2rva(va): return va - IMAGEBASE
def rva2va(rva): return rva + IMAGEBASE
def f2o(va):
    rva = va - IMAGEBASE
    for n,sva,vs,raw,rs in SECS:
        if sva <= rva < sva+max(vs,rs): return raw + (rva-sva)
    raise KeyError(hex(va))
def sec_of(va):
    rva = va - IMAGEBASE
    for n,sva,vs,raw,rs in SECS:
        if sva <= rva < sva+max(vs,rs): return n
    return None
TEXT = next(s for s in SECS if s[0]=='.text')
TEXT_VA0 = TEXT[1]+IMAGEBASE
TEXT_VA1 = TEXT[1]+TEXT[2]+IMAGEBASE
