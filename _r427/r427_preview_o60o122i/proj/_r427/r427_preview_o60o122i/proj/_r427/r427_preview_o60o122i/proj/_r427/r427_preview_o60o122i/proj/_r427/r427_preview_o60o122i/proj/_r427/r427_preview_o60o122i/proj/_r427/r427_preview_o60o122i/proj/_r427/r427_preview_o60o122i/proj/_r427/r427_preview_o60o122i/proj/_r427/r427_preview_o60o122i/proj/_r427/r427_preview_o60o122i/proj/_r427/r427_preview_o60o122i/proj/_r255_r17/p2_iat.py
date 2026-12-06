import struct, pefile, collections, json
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P)
base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return (n,v,vs,pr,rs)
    return None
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
    o=off(va); return data[o:o+n] if o is not None else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
tbytes=data[TPR:TPR+TRS]

# 1. ordered import entries with FT slot VA
ents=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    ft=e.struct.FirstThunk+base
    for i,imp in enumerate(e.imports):
        ents.append((e.dll.decode(), i, ft+4*i, imp.name.decode() if imp.name else "ord#%d"%imp.ordinal))
print("total import entries:", len(ents), "dlls:", len(pe.DIRECTORY_ENTRY_IMPORT))
lo=min(x[2] for x in ents); hi=max(x[2] for x in ents)+4
print("IAT span VA %#x..%#x size %d bytes (%d dwords)"%(lo,hi,hi-lo,(hi-lo)//4))

# 2. exact identical span: compare forward from 0x80f220
o1=off(lo); o2=off(0x80f220)
ln=0
while o1+ln<len(data) and o2+ln<len(data) and data[o1+ln]==data[o2+ln]: ln+=1
print("identical run starting at IAT lo vs 0x80f220: %d bytes" % ln)
# also compare backward
lb=0
while o1-lb-1>=0 and data[o1-lb-1]==data[o2-lb-1]: lb+=1
print("identical backward: %d bytes" % lb)
print("=> copy at 0x80f220 covers VA %#x..%#x, i.e. offsets %+#x..%+#x rel IAT lo"%(lo-lb, lo+ln, -lb, ln))

# 3. does the duplicate extend beyond IAT (align gap)?
print("tail after IAT end: IAT %s | copy %s"%(blk(hi,24).hex(' '), blk(0x80f220+(hi-lo),24).hex(' ')))
print("head before IAT lo: IAT %s | copy %s"%(blk(lo-24,24).hex(' '), blk(0x80f220-24,24).hex(' ')))

# 4. scan whole .rdata for other identical copies of the IAT block
probe=blk(lo, 256)
positions=[];k=0
rd=[s for s in secs if s[0]==".rdata"][0]
RV,RVS,RPR,RRS=rd[1],rd[2],rd[3],rd[4]
rdb=data[RPR:RPR+RRS]
while True:
    p=rdb.find(probe,k)
    if p<0: break
    positions.append(RV+p); k=p+1
print("copies of first 256B of IAT inside .rdata:", [hex(x) for x in positions])

# 5. refs to duplicate block from EVERY section (raw imm32)
print("== refs (raw imm32) to 0x80f220..0x80f220+0x3e0 from all sections ==")
tot=0; where=collections.Counter()
for tgt in range(0x80f220, 0x80f220+0x3e0, 4):
    pat=struct.pack("<I",tgt)
    for n,v,vs,pr,rs in secs:
        if n==".rdata": continue
        s=data[pr:pr+rs]; k=0
        while True:
            p=s.find(pat,k)
            if p<0: break
            tot+=1; where[(n,v+p)]+=1; k=p+1
print("total refs to duplicate block:", tot, "sites:", len(where))
for (n,va),c in sorted(where.items())[:20]: print(" ", n, hex(va), c)

# 6. stub verification: each table entry should be a 6-byte ff 25 <slot> stub matching order
stubs=[]
for run_start,run_len in [(0x80f220,9),(0x80f250,5),(0x80f278,22),(0x80f2d4,6),(0x80f2f0,162),(0x80f5b4,96),(0x80f738,3),(0x80f748,5),(0x80f7b0,13),(0x80f7e8,15)]:
    for i in range(run_len):
        stubs.append(dw(run_start+4*i))
print("stub count from runs:", len(stubs))
# per-dll expected: KERNEL32 162 @0x3e10d0 etc
expect=[]
for e in pe.DIRECTORY_ENTRY_IMPORT:
    n=len(e.imports)
    if n in (1,7,11,19):  # DLLs whose tables are not in the 0x80f220 run set (filtered by run>=3)
        pass
ok=0; bad=[]
for s in stubs:
    o=off(s)
    if o is None: bad.append((hex(s),"nooff")); continue
    b=data[o:o+6]
    if b[0]==0xff and b[1]==0x25:
        tgt=struct.unpack("<I",b[2:6])[0]
        ok+=1
    else:
        bad.append((hex(s), b.hex(' ')))
print("stubs that are ff 25 abs32:", ok, "of", len(stubs), "bad:", len(bad), bad[:5])
# 7. match: stub jmp targets vs IAT slot order
slotval=[dw(x[2]) for x in ents]
stubtgt=[]
for s in stubs:
    o=off(s); stubtgt.append(struct.unpack("<I",data[o+2:o+6])[0])
print("stub jmp target set == IAT slot set:", set(stubtgt)==set(x[2] for x in ents))
# multiset compare per dll order
pos={x[2]:i for i,x in enumerate(ents)}
seq=[pos.get(t) for t in stubtgt]
print("all stub targets are IAT slots:", all(x is not None for x in seq))
mono=all(seq[i]<seq[i+1] for i in range(len(seq)-1))
print("stub order strictly increasing in IAT index:", mono)
allidx=set(seq)
print("distinct slots covered by stubs:", len(allidx), "of", len(ents))
missing=[ents[i][:2] for i in range(len(ents)) if i not in allidx]
print("slots without stub:", len(missing), missing[:8])
