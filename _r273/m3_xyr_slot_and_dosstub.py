import struct,hashlib
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
DET=0x497000; DVA=0xb93000
raw=d[DET:DET+0x3000]
print("== 1. main DOS header vs .detour +0x40 copy: full 0x108 diff ==")
a=d[0:0x108]; b=raw[0x40:0x40+0x108]
diff=[i for i in range(0x108) if a[i]!=b[i]]
print(" differing byte count:",len(diff))
print(" first diff at %#x, ranges:"%diff[0], end=" ")
# compress into ranges
rs=[];s=diff[0];pv=diff[0]
for x in diff[1:]:
    if x==pv+1: pv=x
    else: rs.append((s,pv)); s=x; pv=x
rs.append((s,pv))
print([ (hex(x),hex(y)) for x,y in rs])
for x,y in rs:
    print("  range %#x..%#x main=%s copy=%s"%(x,y,a[x:y+1].hex(),b[x:y+1].hex()))

print("\n== 2. xyr IAT slot .rdata VA 0x7e1758 : code refs ==")
tgt=0x7e1758
pat=struct.pack('<I',tgt); i=0; hits=[]
while True:
    j=d.find(pat,i)
    if j<0: break
    hits.append(j); i=j+1
print(" exact LE dword occurrences anywhere:",len(hits),[hex(h) for h in hits])
# also try displacement-only encoding: 58 17 7e 00 preceded by modrm with disp32 (80/88 pattern)
print("\n== 3. .detour descriptor table internal layout map ==")
# scan .detour for arrays of RVAs that resolve into .detour
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def r2o(rva):
    va=rva+0x400000
    for n,v0,vs,pr,rs_ in SEC:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
def dstr(rva):
    o=r2o(rva)
    if o is None: return None
    e=d.index(b'\0',o)
    return d[o:e].decode('latin1')
# descriptors
base=r2o(0x7955c0)
print(" descriptors at .detour+%#x"%(base-DET))
tot=0; tiling=[]
for i in range(16):
    oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,base+20*i)
    n=1
    while struct.unpack_from('<I',d,r2o(ft)+4*n)[0]!=0: n+=1
    tot+=n+1
    tiling.append((dstr(name),ft,n+1))
    print("  [%2d] %-12s OFT %#010x (.detour+%#05x) FT %#010x cells %d"%(i,dstr(name),oft,oft-0x793000,ft,n+1))
print(" total cells incl terminators:",tot)
print("\n tiling of FT spans:")
srt=sorted(tiling,key=lambda x:x[1])
ok=True
for k in range(len(srt)-1):
    e=srt[k][1]+4*srt[k][2]
    if e!=srt[k+1][1]: ok=False; print("  GAP/BREAK after %-12s %#x -> next %#x"%(srt[k][0],e,srt[k+1][1]))
print(" contiguous:",ok,"span %#x..%#x"%(srt[0][1],srt[-1][1]+4*srt[-1][2]))
print("\n== 4. xyr OFT contents ==")
print(" desc0 OFT rva 0x793148 -> .detour+0x148", "cells:",[hex(struct.unpack_from('<I',d,r2o(0x793148)+4*k)[0]) for k in range(3)])
print("\n== 5. .detour tail after descriptor table ==")
print(" desc table end .detour+%#x ; section vsz %#x ; raw nonzero to %#x"%(base-DET+16*20,0x2718,max(i for i,b in enumerate(raw) if b)))
