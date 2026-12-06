import struct, pefile, json, collections
from capstone import *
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
            if 0<=d<rs and d+4<=len(data): return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
slots={}
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    slots[V]=n
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n=32):
    o=off(va); return [(a,sz,m,op) for a,sz,m,op in md.disasm_lite(data[o:o+n],va)] if o is not None else []
SUS=0x4c9150
print("[1] 0x4c9150 code:",dis(SUS,24))
# count slot occurrences
occ=collections.Counter()
tbl_with=0
for V in VT:
    hit=False
    for i in range(slots[V]):
        w=dw(V+4*i); occ[w]+=1
        if w==SUS: hit=True
    tbl_with+= 1 if hit else 0
print("[2] 0x4c9150 appears in slots: %d times ; tables containing it: %d/%d"%(occ[SUS],tbl_with,len(VT)))
# is it in the IAT/thunk region? check raw bytes neighbours and whether referenced elsewhere
cnt_all=0; pos=[]
o0=off(SUS)
for s in secs:
    pass
raw=data.find(struct.pack("<I",SUS))
print("[3] dword 0x4c9150 occurrences in whole file: %d (first raw off 0x%x)"%(data.count(struct.pack("<I",SUS)),raw))
# purecall conventional shape: 32 33? check typical MSVC _purecall: push offset ; call _purecall_handler? 
print("[4] 8 preceding dwords at 0x4c9140:",[hex(dw(0x4c9140+4*i) or 0) for i in range(6)])
# rank consistency of shared PA (recompute) + slot index histogram for SUS
idx=collections.Counter()
for V in VT:
    for i in range(slots[V]):
        if dw(V+4*i)==SUS: idx[i]+=1
print("[5] slot-index histogram of 0x4c9150:",sorted(idx.items())[:20])
# distribution: other high-share PAs
top=occ.most_common(12)
print("[6] top slot values by occurrence:",[(hex(a),n) for a,n in top])
# how many distinct slot values total
print("[7] distinct slot values=%d ; slots total=%d"%(len(occ),sum(occ.values())))
# counts: values appearing exactly once
print("[8] values with count==1: %d ; count>=2: %d"%(sum(1 for v in occ.values() if v==1),sum(1 for v in occ.values() if v>=2)))
json.dump(dict(sus_occ=occ[SUS],sus_tables=tbl_with,dw_occurrences=data.count(struct.pack("<I",SUS)),
               idx=dict(idx),distinct=len(occ),total=sum(occ.values()),
               once=sum(1 for v in occ.values() if v==1),
               top=[[hex(a),n] for a,n in top]),open("_r254_r17/m7.json","w"))
