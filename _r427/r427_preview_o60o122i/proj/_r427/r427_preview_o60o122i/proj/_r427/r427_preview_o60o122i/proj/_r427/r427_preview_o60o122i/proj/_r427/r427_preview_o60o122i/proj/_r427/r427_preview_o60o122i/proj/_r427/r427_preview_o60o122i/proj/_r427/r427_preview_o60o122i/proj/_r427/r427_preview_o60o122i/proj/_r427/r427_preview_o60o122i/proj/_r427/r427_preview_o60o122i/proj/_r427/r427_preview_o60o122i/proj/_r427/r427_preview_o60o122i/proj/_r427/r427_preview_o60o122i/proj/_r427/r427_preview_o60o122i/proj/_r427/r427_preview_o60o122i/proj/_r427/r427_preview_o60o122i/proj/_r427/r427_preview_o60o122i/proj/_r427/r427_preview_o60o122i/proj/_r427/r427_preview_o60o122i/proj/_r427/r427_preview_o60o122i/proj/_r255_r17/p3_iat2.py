import struct, pefile, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return (n,v,vs,pr,rs)
def secname(va):
    s=sec_of(va); return s[0] if s else None
def off(va):
    s=sec_of(va)
    if not s: return None
    n,v,vs,pr,rs=s; d=va-v
    return pr+d if 0<=d<rs else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def blk(va,n):
    o=off(va); return data[o:o+n] if o is not None else b""
print("== per-DLL import descriptor verbatim ==")
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base; oft=e.struct.OriginalFirstThunk+base
    print("%-14s OFT=%#010x [%s] FT=%#010x [%s] n=%d"%(e.dll.decode(),oft,secname(oft),ft,secname(ft),len(e.imports)))
print()
print("== full IAT slot listing per dll (first/last) ==")
allslots=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base; n=len(e.imports)
    allslots.append((e.dll.decode(),ft,n,sorted(x.name.decode() if x.name else "ord#%d"%x.ordinal for x in e.imports)))
    print("%-14s %#010x..%#010x  n=%d"%(e.dll.decode(),ft,ft+4*(n-1),n))
# contiguous IAT really = min..max of FT with n
print()
print("dup block 0x80f220 vs IAT 0x7e1000 direct compare 0x400:")
a=blk(0x7e1000,0x400); b=blk(0x80f220,0x400)
print(" equal:", a==b, "diff count:", sum(1 for x,y in zip(a,b) if x!=y))
print(" refs to 0x80f220 block from .text (raw imm32):")
tb=blk(0x401000,0x3e0000); TV=0x401000
hits=[]
for tgt in range(0x80f220,0x80f220+0x400,4):
    pat=struct.pack("<I",tgt); k=0
    while True:
        p=tb.find(pat,k)
        if p<0: break
        hits.append((tgt,TV+p)); k=p+1
print("  total:", len(hits), "targets:", sorted(set(hex(t) for t,_ in hits))[:6])
print(" refs to 0x80f220 block from .data/.detour (raw imm32):")
hits2=[]
for name in (".data",".detour",".rsrc"):
    s=[x for x in secs if x[0]==name][0]; raw=data[s[3]:s[3]+s[4]]
    for tgt in range(0x80f220,0x80f220+0x400,4):
        pat=struct.pack("<I",tgt); k=0
        while True:
            p=raw.find(pat,k)
            if p<0: break
            hits2.append((name,tgt,s[1]+p)); k=p+1
print("  total:", len(hits2), hits2[:6])
print()
print("== stub chain check (all ff25 ff15 stubs referencing IAT slots) ==")
# find stubs anywhere in .text: ff 25 <imm32 in IAT range>
stub=collections.Counter(); stublist=[]
i=0
while i < len(tb)-6:
    if tb[i]==0xff and tb[i+1]==0x25:
        t=struct.unpack("<I",tb[i+2:i+6])[0]
        if 0x7e0000<=t<0x7e1800:
            stublist.append((TV+i,t)); stub[t]+=1
    i+=1
print(" ff25 stubs to 0x7e0000..0x7e1800:", len(stublist), "distinct slots:", len(stub))
i=0; stublist15=[]
while i < len(tb)-6:
    if tb[i]==0xff and tb[i+1]==0x15:
        t=struct.unpack("<I",tb[i+2:i+6])[0]
        if 0x7e0000<=t<0x7e1800: stublist15.append((TV+i,t))
    i+=1
print(" ff15 call-inds to same window:", len(stublist15))
# do the 0x80f220 table entries = the stubs?
tabs=[]
for rs,rl in [(0x80f220,9),(0x80f250,5),(0x80f278,22),(0x80f2d4,6),(0x80f2f0,162),(0x80f5b4,96),(0x80f738,3),(0x80f748,5),(0x80f7b0,13),(0x80f7e8,15)]:
    tabs.append((rs,[dw(rs+4*k) for k in range(rl)]))
tot=sum(len(v) for _,v in tabs)
print(" table entries total:", tot)
entries=set(v for _,v in tabs)
print(" all entries are stub VAs:", all(any(x==e for e,_ in stublist) for e in entries), " distinct:", len(entries))
print(" stubs total:", len(stublist), " => table entries cover %d of %d stubs"%(len(entries&set(x[0] for x in stublist)), len(stublist)))
