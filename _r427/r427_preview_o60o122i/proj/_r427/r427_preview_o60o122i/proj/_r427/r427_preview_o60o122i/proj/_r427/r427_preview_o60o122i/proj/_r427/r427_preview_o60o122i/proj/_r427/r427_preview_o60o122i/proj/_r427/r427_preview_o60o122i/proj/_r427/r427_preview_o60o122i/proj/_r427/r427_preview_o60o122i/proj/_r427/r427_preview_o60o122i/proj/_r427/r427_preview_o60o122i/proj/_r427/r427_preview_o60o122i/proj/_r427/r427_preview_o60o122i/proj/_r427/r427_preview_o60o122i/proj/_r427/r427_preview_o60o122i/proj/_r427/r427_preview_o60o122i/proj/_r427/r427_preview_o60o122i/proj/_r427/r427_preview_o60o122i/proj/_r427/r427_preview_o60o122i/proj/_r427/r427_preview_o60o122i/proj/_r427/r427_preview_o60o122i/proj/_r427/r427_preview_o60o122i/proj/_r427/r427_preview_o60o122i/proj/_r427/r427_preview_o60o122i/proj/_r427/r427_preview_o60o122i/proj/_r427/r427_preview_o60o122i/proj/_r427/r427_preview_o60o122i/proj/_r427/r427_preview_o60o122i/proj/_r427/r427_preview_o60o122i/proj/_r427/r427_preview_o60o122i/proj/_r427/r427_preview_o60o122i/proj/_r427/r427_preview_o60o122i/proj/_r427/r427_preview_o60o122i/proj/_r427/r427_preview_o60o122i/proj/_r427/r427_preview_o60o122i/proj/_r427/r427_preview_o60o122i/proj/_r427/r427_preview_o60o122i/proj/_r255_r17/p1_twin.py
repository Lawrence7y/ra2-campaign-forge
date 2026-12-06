import struct, pefile
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P)
base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
tbytes=data[TPR:TPR+TRS]
print("== sections ==")
for s in secs: print("%-8s VA=%#010x VSZ=%#08x RAW=%#08x RSZ=%#08x"%(s[0],s[1],s[2],s[3],s[4]))
print("base",hex(base))
print("== region ownership ==")
for va in (0x7e1000,0x80f220,0x80f2f0,0x40f828,0x411064):
    print(hex(va), secname(va))
print("== byte identity 0x7e1000 vs 0x80f220 (window 0x600) ==")
o1=off(0x7e1000); o2=off(0x80f220)
a=data[o1:o1+0x600]; b=data[o2:o2+0x600]
print("identical:", a==b, "len", len(a))
if a!=b:
    diffs=[i for i in range(len(a)) if a[i]!=b[i]]
    print("diff bytes:", len(diffs), "first", diffs[:8])
print("== import dir ==")
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk; oft=e.struct.OriginalFirstThunk
    n=sum(1 for _ in e.imports)
    print("%-24s OFT=%#x FT=%#x n=%d"%(e.dll.decode(),oft,ft,n), "FT sec",secname(ft))
print("== delay import ==")
print([d.dll.decode() for d in getattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT',[])])
print("== who references 0x7e1000..0x7e1600 raw imm32 in .text ==")
tot=0
for tgt in range(0x7e1000,0x7e1600,4):
    pat=struct.pack("<I",tgt); k=0; hits=[]
    while True:
        p=tbytes.find(pat,k)
        if p<0: break
        hits.append(TV+p); k=p+1
    if hits: tot+=len(hits); print(hex(tgt),"hits",len(hits),[hex(x) for x in hits[:4]])
print("total refs to 0x7e1000 block:",tot)
print("== thunk targets: first bytes at sample table entries ==")
for va in (0x40f828,0x40fbb6,0x410122,0x410602,0x4107f6,0x411044,0x411064):
    o=off(va); print(hex(va), data[o:o+8].hex(' '), secname(va))
