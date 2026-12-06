import struct, pefile, json
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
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
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def colinfo(col):
    return dict(sig=dw(col),off=dw(col+4),cdoff=dw(col+8),td=dw(col+0xC),chd=dw(col+0x10))
for V in (0x7e195c,0x7edfac,0x7f108c):
    col=dw(V-4); ci=colinfo(col)
    print("V=%#x col=%#x %s"%(V,col,ci))
    print("   TD name:",cstr(ci["td"]+8), " TD va",hex(ci["td"]), "sec",secname(ci["td"]))
    chd=ci["chd"]; print("   CHD @%#x sig=%d attr=%#x nBase=%d pBaseArr=%#x sec=%s"%(chd,dw(chd),dw(chd+4),dw(chd+8),dw(chd+0xC),secname(chd)))
    arr=dw(chd+0xC); n=dw(chd+8)
    for i in range(n):
        bcd=dw(arr+4*i)
        pTD=dw(bcd); ncb=dw(bcd+4)
        mdisp=struct.unpack("<i",struct.pack("<I",dw(bcd+8)))[0]
        pdisp=struct.unpack("<i",struct.pack("<I",dw(bcd+0xC)))[0]
        vdisp=struct.unpack("<i",struct.pack("<I",dw(bcd+0x10)))[0]
        print("     BCD[%d] %#x TD=%s ncb=%d mdisp=%d pdisp=%d vdisp=%d"%(i,bcd,cstr(pTD+8),ncb,mdisp,pdisp,vdisp))
print()
print("== compare with a normal class COL, e.g. TeamClass ==")
for V in VT[:1]:
    pass
# find TeamClass
import collections
names={}
for V in VT:
    col=dw(V-4); td=dw(col+0xC) if col else None
    nm=cstr(td+8) if td else None
    names.setdefault(nm,[]).append(V)
for tgt in (".?AVTeamClass@@",".?AVHouseClass@@"):
    for V in names.get(tgt,[])[:1]:
        col=dw(V-4); ci=colinfo(col)
        print(tgt,"V=%#x"%V,ci)
        chd=ci["chd"]; n=dw(chd+8); arr=dw(chd+0xC)
        print("   CHD nBase=%d"%n)
        for i in range(n):
            bcd=dw(arr+4*i); pTD=dw(bcd)
            print("     BCD[%d] TD=%s mdisp=%d pdisp=%d vdisp=%d"%(i,cstr(pTD+8),struct.unpack("<i",struct.pack("<I",dw(bcd+8)))[0],struct.unpack("<i",struct.pack("<I",dw(bcd+0xC)))[0],struct.unpack("<i",struct.pack("<I",dw(bcd+0x10)))[0]))
print()
print("== disasm first slot of trio (single-window, detail ok) ==")
md=Cs(CS_ARCH_X86, CS_MODE_32)
for va in (0x6d1770,0x7fab38,0x805ea0,0x809060,0x4f4240):
    o=off(va); code=data[o:o+32]
    print(" %#x (%s): %s"%(va,secname(va),code.hex(' ')))
    for ins in md.disasm(code, va):
        print("    %#x %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); break
print()
print("== does 0x5518 appear as imm in any instruction near these vtables? ==")
pat=struct.pack("<I",0x5518)
tb=data[0x1000:0x1000+0x3e0000]
k=0; hits=[]
while True:
    p=tb.find(pat,k)
    if p<0: break
    hits.append(0x401000+p); k=p+1
print(" raw occurrences of dword 0x5518 in .text:",len(hits),[hex(x) for x in hits[:10]])
for va in hits[:6]:
    o=off(va); print("   ctx %#x: %s"%(va, data[o-8:o+8].hex(' ')))
