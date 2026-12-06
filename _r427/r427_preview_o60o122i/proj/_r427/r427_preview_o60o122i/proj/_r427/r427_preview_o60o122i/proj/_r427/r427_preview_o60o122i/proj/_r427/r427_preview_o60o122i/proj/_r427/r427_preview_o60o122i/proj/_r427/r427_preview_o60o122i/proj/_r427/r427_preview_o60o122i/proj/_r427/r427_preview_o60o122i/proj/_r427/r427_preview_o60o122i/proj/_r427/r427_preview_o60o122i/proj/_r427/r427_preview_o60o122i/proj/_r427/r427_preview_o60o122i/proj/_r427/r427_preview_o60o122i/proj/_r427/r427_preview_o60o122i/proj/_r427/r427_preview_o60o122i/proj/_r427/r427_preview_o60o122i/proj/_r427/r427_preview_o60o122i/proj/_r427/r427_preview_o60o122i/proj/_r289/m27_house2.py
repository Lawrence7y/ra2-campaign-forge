import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
D=open('ra2bench/gamemd.exe','rb').read()
def va_of(off): return off+0x400000+0x1000-0x1000  # placeholder
pe_secs=[('.text',0x1000,0x7d038d),('.rdata',0x7d1000,0x813000),('.data',0x813000,0x87e000)]
def find_va(pat):
    out=[];i=0
    while True:
        j=D.find(pat,i)
        if j<0: break
        out.append(j); i=j+1
    return out
def off2va(o):
    # PE: .text raw 0x1000->VA 0x401000; .rdata raw 0x7c1000? use pefile instead
    import pefile
    pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
    for s in pe.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+s.SizeOfRawData:
            return 0x400000+s.VirtualAddress+(o-s.PointerToRawData)
    return None
print("=== 1 locate .?AVHouseClass@@ in file ===")
for p in (b'.?AVHouseClass@@',):
    for off in find_va(p):
        print("  off=%#x va=%s"%(off, ("%08x"%off2va(off)) if off2va(off) else None))
print("=== 2 find COL/vtable pointing at that TD, then name CONSTRUCTOR by vptr write ===")
import pefile
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
IB=0x400000
def rd2(va,n):
    rva=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.SizeOfRawData:
            o=s.PointerToRawData+(rva-s.VirtualAddress); return D[o:o+n]
    return b''
def d32(va):
    b=rd2(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
td_va=[off2va(off) for off in find_va(b'.?AVHouseClass@@')][0]
print("  TD name va=%08x  td+8 bytes=%r"%(td_va,rd2(td_va,24)))
cands=[va for va in range(0x7d1000,0x813000,4) if d32(va)==td_va]
print("  COL candidates (word at va == TD):",["%08x"%c for c in cands])
cols=[]
for c in cands:
    # COL layout: sig,0,0,td  -> COL start = c-12
    st=c-12
    if d32(st)==0:
        cols.append(st)
print("  COL starts:",["%08x"%c for c in cols])
vt=[]
for col in cols:
    for va in range(0x7d1000,0x813000,4):
        if d32(va)==col: vt.append(va)
print("  vtable candidates (first slot == COL):",["%08x"%v for v in vt][:10])
for v in vt[:4]:
    print("    vt %08x slots: %s"%(v,["%08x"%(d32(v+4*i) or 0) for i in range(4)]))
