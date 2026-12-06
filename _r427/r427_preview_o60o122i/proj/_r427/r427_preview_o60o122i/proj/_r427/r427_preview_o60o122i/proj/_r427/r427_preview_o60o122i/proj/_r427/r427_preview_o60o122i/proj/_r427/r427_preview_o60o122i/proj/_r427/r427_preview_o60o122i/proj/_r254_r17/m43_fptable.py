import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
blob=data[TPR:TPR+TRS]
# any immediate in .text pointing into 0x80f100..0x80fe00 ?
lo,hi=0x80f100,0x80fe00
hits=[]
for p in range(0,len(blob)-4):
    v=struct.unpack("<I",blob[p:p+4])[0]
    if lo<=v<hi: hits.append((TV+p,v))
print("[1] dword occurrences in .text pointing into 0x80f100..0x80fe00: %d"%len(hits))
print("[2] samples:",[(hex(a),hex(v)) for a,v in hits[:10]])
# also check references from a mov reg,imm32 (B8+r) and lea
print("[3] distinct target addrs referenced: %d"%len(set(v for _,v in hits)))
# Check the 0x80f2f0 table's target family: are they all small functions in 0x40f800..0x411100 — let's dump a few
for t in (dw(0x80f2f0),dw(0x80f2f4),dw(0x80f738)):
    o=off(t); print("    fn 0x%06x bytes=%s"%(t,data[o:o+16].hex()))
# count total .text-pointer dwords in .rdata overall
rd=[s for s in secs if s[0]==".rdata"][0]
n=0
for i in range(rd[4]//4):
    w=dw(rd[1]+4*i)
    if w is not None and TV<=w<TV+TVSZ: n+=1
print("[4] total .text-pointer dwords in whole .rdata: %d ; in 1214 tables: 14044 ; delta=%d"%(n,n-14044))
json.dump(dict(refs=len(hits),distinct=len(set(v for _,v in hits)),
  samples=[[hex(a),hex(v)] for a,v in hits[:10]],total_text_dw= n,delta=n-14044),open("_r254_r17/m43.json","w"))
