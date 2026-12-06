import struct, pefile, json
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
for V in (0x7e195c,0x7edfac,0x7f108c):
    col=V-4
    print("== V=%#x col=%#x =="%(V,col))
    for k in range(-8,10):
        va=col+4*k
        w=dw(va)
        print("  %#x %+3d: %#010x  sec=%s  ascii=%r"%(va,k,w,secname(va), (lambda b: b.decode('ascii','replace') if b else '')(data[off(va):off(va)+12] if off(va) else b'')))
    print("  COL+0x0c -> ",hex(dw(col+0xC)), "STR:",cstr(dw(col+0xC)+8))
    print("  vtable first slots:", [hex(dw(V+4*i)) for i in range(6)])
print()
print("== who writes/stores 0x7e195c / 0x7edfac / 0x7f108c (raw imm32 anywhere) ==")
tb=data[0x1000:0x1000+0x3e0000]
for t in (0x7e195c,0x7edfac,0x7f108c,0x7fa9b8,0x805e48,0x809008,0x5518):
    pat=struct.pack("<I",t); hits=[]
    for name,_,_,pr,rs in secs:
        s=data[pr:pr+rs]; k=0
        while True:
            p=s.find(pat,k)
            if p<0: break
            hits.append((name,hex(([x for x in secs if x[0]==name][0][1])+p))); k=p+1
    print(" %#x refs=%d %s"%(t,len(hits),hits[:8]))
print()
print("== is 21784 == 0x5518 a plausible member offset? compare with class sizes seen in ctor allocs ==")
print("== search .rdata/.data for the dword 0x5518 as a value ==")
pat=struct.pack("<I",0x5518)
for name,v,vs,pr,rs in secs:
    s=data[pr:pr+rs]; k=0; c=0; first=[]
    while True:
        p=s.find(pat,k)
        if p<0: break
        c+=1
        if len(first)<6: first.append(hex(v+p))
        k=p+1
    print("  %-8s count=%d %s"%(name,c,first))
