import sys,struct
sys.path.insert(0,'_r287b')
import pefile
D=open('ra2bench/gamemd.exe','rb').read()
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
secs=[(s.Name.rstrip(b'\x00').decode(),s.VirtualAddress,s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]
print("sections:",[(n,hex(0x400000+v),hex(rs)) for n,v,rs,pr in secs])
def rd2(va,n):
    rva=va-IB
    for n2,v,rs,pr in secs:
        if v<=rva<v+rs:
            o=pr+(rva-v); return D[o:o+n]
    return b''
def d32(va):
    b=rd2(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd2(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
TD=0x824500
print("TD@%08x bytes=%s"%(TD,rd2(TD,16).hex()))
hits=[]
for n,v,rs,pr in secs:
    for off in range(0,rs,4):
        va=IB+v+off
        b=rd2(va,4)
        if len(b)<4: continue
        if struct.unpack('<I',b)[0]==TD: hits.append(va)
print("refs to TD struct:",["%08x"%h for h in hits])
print("=== try vtable scan: for each candidate vt, does tn(vt) == HouseClass? ===")
found=[]
for n,v,rs,pr in secs:
    if n not in ('.rdata','.data'): continue
    for off in range(0,rs,4):
        va=IB+v+off
        name=tn(va)
        if name and 'HouseClass' in name:
            found.append((va,name))
print("vtables whose RTTI mentions HouseClass:",["%08x %s"%(a,n) for a,n in found][:20])
for va,name in found[:6]:
    print("  vt %08x name=%s slots=%s"%(va,name,["%08x"%(d32(va+4*i) or 0) for i in range(6)]))
