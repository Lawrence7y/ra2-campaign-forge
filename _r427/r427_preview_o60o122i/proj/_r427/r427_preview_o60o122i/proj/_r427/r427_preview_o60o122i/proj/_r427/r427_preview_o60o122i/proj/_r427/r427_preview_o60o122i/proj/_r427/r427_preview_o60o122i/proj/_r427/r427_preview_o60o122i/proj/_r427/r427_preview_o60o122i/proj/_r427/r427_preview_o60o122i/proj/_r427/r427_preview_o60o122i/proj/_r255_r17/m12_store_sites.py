import struct, pefile, json, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def blk(va,n):
    o=off(va); return data[o:o+n] if o is not None else b""
md=Cs(CS_ARCH_X86, CS_MODE_32)
def dis(va,n):
    o=off(va); return list(md.disasm(data[o:o+n],va))
# 8 sites of imm32 0x5518 ; identify the exact instruction at each
sites=[0x40d29d,0x5bda6a,0x5be0b6,0x5be9bf,0x5be9cf,0x6922cd,0x6cfe32,0x6d023b]
print("== 0x5518 immediates: exact instruction and target vtable ==")
for s in sites:
    for ins in dis(s-12, 30):
        if ins.address<=s<ins.address+ins.size:
            o=off(ins.address); raw=data[o:o+ins.size]
            imm=struct.unpack("<I",raw[6:10])[0] if len(raw)>=10 else None
            print("  site %#x -> %#x %-7s %-28s bytes=%s"%(s,ins.address,ins.mnemonic,ins.op_str,raw.hex(' ')))
            break
print()
print("== dispatcher pattern: which vtable goes into a fixed slot after 0x5518 store ==")
# print full sequences
for s in (0x40d29d,0x5bda6a,0x5be0b6,0x6922cd):
    print(" -- window %#x --"%(s-24))
    for ins in dis(s-24, 60):
        print("    %#x %-14s %-8s %s"%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str))
print()
print("== invariant: for each of the 3 trio tables the store target disp equals the COL+4 value ==")
for V,site in ((0x7e195c,0x40d2a1),(0x7edfac,0x5be9d3),(0x7f108c,0x6922d1)):
    print("  V=%#x stored at %#x ; COL+4 = %d"%(V,site,struct.unpack("<i",data[off(V-4)+4:off(V-4)+8])[0]))
