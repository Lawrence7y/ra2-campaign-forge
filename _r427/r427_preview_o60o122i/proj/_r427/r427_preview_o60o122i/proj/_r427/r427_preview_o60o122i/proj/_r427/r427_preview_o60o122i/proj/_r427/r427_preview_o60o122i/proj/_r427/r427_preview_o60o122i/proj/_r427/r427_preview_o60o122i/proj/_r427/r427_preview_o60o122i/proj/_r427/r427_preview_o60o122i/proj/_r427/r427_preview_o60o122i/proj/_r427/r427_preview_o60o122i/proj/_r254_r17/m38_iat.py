import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
imps=[]
pe2=pefile.PE(P)
for e in getattr(pe2,"DIRECTORY_ENTRY_IMPORT",[]):
    for imp in e.imports:
        imps.append((e.dll,imp.name,imp.address-(0)))
iats=[(a,n) for d,n,a in imps]
print("[1] IAT entries=%d ; VA range 0x%x..0x%x"%(len(iats),min(a for a,_ in iats),max(a for a,_ in iats)))
# covered uncovered runs at 0x7e1000-0x7e1600 : all inside IAT?
unc=[0x7e1000,0x7e1030,0x7e1058,0x7e10b4,0x7e10d0,0x7e1394,0x7e1518,0x7e1528,0x7e1590,0x7e15c8]
iatmin=min(a for a,_ in iats); iatmax=max(a for a,_ in iats)+4
print("[2] IAT range: 0x%x..0x%x ; uncovered runs inside IAT range: %d/%d"%(
    iatmin,iatmax,sum(1 for u in unc if iatmin<=u<iatmax),len(unc)))
print("[3] sample IAT: ",iats[:3])
print("[4] 0x7e1000 dword=0x%x is an IAT slot? %s"%(dw(0x7e1000), iatmin<=0x7e1000<iatmax))
odd=[0x7f96f8,0x7f9770,0x7fa274,0x7fa3e8]
for a in odd:
    o=off(a); print("   0x%06x raw=%r"%(a,data[o:o+16]))
json.dump(dict(iat=len(iats),iatmin=iatmin,iatmax=iatmax,
  inside=sum(1 for u in unc if iatmin<=u<iatmax)),open("_r254_r17/m38.json","w"))
