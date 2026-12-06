import struct, pefile, collections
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
def blk(va,n):
    o=off(va); return data[o:o+n] if o is not None else b""
D=pe.OPTIONAL_HEADER.DATA_DIRECTORY
for i,(nm) in enumerate(["EXPORT","IMPORT","RESOURCE","EXCEPTION","SECURITY","RELOC","DEBUG","ARCH","GLOBALPTR","TLS","LOADCFG","BOUNDIMPORT","IAT","DELAYIMPORT"]):
    e=D[i]
    if e.VirtualAddress: print("%-12s RVA=%#010x(VA %#010x) size=%#x sec=%s"%(nm,e.VirtualAddress,base+e.VirtualAddress,e.Size,secname(base+e.VirtualAddress)))
print()
print("== IAT directory (index 12) vs real IAT ==")
print(" dir says:", hex(D[12].VirtualAddress), "len", D[12].Size, "=> VA", hex(base+D[12].VirtualAddress), "..", hex(base+D[12].VirtualAddress+D[12].Size))
print()
print("== what are the values at 0x40f828..0x411064? sample bytes ==")
for va in (0x40f828,0x40fbb6,0x40fc20,0x410122,0x410602,0x4107f6,0x410a42,0x411044,0x411064):
    o=off(va); b=data[o:o+24]
    print(hex(va), b.hex(' '), "|", ''.join(chr(c) if 32<=c<127 else '.' for c in b))
print()
print("== duplicate extent precise ==")
o_iat=off(0x7e1000); o_dup=off(0x80f220)
fwd=0
while data[o_iat+fwd]==data[o_dup+fwd]: fwd+=1
bwd=0
while o_iat-bwd-1>=0 and data[o_iat-bwd-1]==data[o_dup-bwd-1]: bwd+=1
print("dup start VA %#x (bwd %d) end VA %#x (fwd %d) len %d"%(0x7e1000-bwd,bwd,0x7e1000+fwd,fwd,fwd+bwd))
print("== what follows / precedes both copies ==")
print(" IAT  side before:", blk(0x7e1000-bwd-16,16).hex(' '))
print(" dup  side before:", blk(0x80f220-bwd-16,16).hex(' '))
print(" IAT  side after :", blk(0x7e1000+fwd,16).hex(' '))
print(" dup  side after :", blk(0x80f220+fwd,16).hex(' '))
print()
print("== whole .rdata structure: dwords in .rdata pointing into .rdata (name tables) / .text ==")
# check OFT contents: import-by-name structs at .detour
print("== .detour sample (OFT target) ==")
print(blk(0xb93720,64).hex(' '))
print("== xyr.dll entry ==")
for e in pe.DIRECTORY_ENTRY_IMPORT:
    if e.dll.decode()=="xyr.dll":
        for imp in e.imports: print("  name:",imp.name,"addr VA",hex(imp.address),"thunk",hex(e.struct.FirstThunk+base))
print()
print("== is 0x80f220 block referenced by anything except raw imm32? check relocs/rsrc ==")
print(" reloc dir:", hex(D[5].VirtualAddress), D[5].Size)
# check whether 0x80f220 lies in a region with high entropy / was appended
print("== neighbours of dup block: readable dwords ==")
for va in range(0x80f160,0x80f260,4):
    print(hex(va), hex(dw(va)) if dw(va) is not None else None, secname(va))
