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
print("sections:")
for s in secs: print("  %-8s %#010x vsz %#08x raw %#08x rsz %#08x"%(s[0],s[1],s[2],s[3],s[4]))
print()
print("OFT target 0x793148 sec:", secname(0x793148), "bytes:", blk(0x793148,32).hex(' '))
print("name 0x7954c2 sec:", secname(0x7954c2), "bytes:", blk(0x7954c2,32), "|", blk(0x7954c2,32).replace(b"\x00",b" "))
print("KERNEL32 OFT entries first 6:", [hex(dw(0x793150+4*i)) for i in range(6)])
print("ILT slot0 target 0x793150 ->", hex(dw(0x793150)), "content:", blk(dw(0x793150),24).hex(' '))
print()
print("== IAT file values: distribution by section ==")
ents=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base
    for i,imp in enumerate(e.imports):
        ents.append((e.dll.decode(),i,ft+4*i,imp.name.decode() if imp.name else "ord#%d"%imp.ordinal))
c=collections.Counter()
for dll,i,va,nm in ents:
    v=dw(va); c[secname(v) if v is not None else None]+=1
print(c)
print("== is IAT value == some function start? check 20 targets for prologue-ish and prior byte ==")
import random
for dll,i,va,nm in ents[:20]:
    v=dw(va)
    print("  %-14s %-28s slot %#x -> %#x  prior=%s  bytes=%s"%(dll,nm,va,v,blk(v-4,4).hex(' ') if v else '-',blk(v,10).hex(' ') if v else '-'))
print()
print("== compare IAT value vs the actual API: e.g. does 0x40fbb6 look like CreateFileA wrapper? check what calls exist ==")
print("== .detour section content head ==")
dt=[s for s in secs if s[0]==".detour"][0]
print(data[dt[3]:dt[3]+128].hex(' '))
print("IMPORT DESC at 0xb955c0:")
for k in range(20):
    d=blk(0xb955c0+20*k,20)
    if len(d)<20: break
    oft,ts,fc,nm,ft=struct.unpack("<IIIII",d)
    if oft==0 and nm==0 and ft==0: print("  end at +%d"%(20*k)); break
    print("  OFT=%#x TimeDate=%#x Fwd=%#x Name=%#x(%r) FT=%#x"%(oft,ts,fc,nm,blk(nm,20).split(b"\0")[0] if nm else b"",ft))
print()
print("== .text region 0x40f800..0x40f840 raw ==")
print(blk(0x40f800,64).hex(' '))
print("== who references region 0x40f828..0x411064 (raw imm32 in .text) count ==")
tb=blk(0x401000,0x3e0000); TV=0x401000
cnt=0; tg=set()
for t in range(0x40f828,0x411070,4):
    pat=struct.pack("<I",t); k=0
    while True:
        p=tb.find(pat,k)
        if p<0: break
        cnt+=1; tg.add(t); k=p+1
print(" refs:",cnt,"distinct targets:",len(tg))
