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
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR=text[1],text[2],text[3]
def is_text(va): return TV<=va<TV+TVSZ
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def head(va,n=20):
    o=off(va)
    if o is None: return []
    return [(a,sz,nm,op) for a,sz,nm,op in md.disasm_lite(data[o:o+n],va)]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
slots={}
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not is_text(w): break
        n+=1
    slots[V]=n
U=0x7f5c70
print("UnitClass vt=0x%x slots=%d  end=0x%x  term=%r"%(U,slots[U],U+4*slots[U],hex(dw(U+4*slots[U]))))
tg=[dw(U+4*i) for i in range(slots[U])]
print("distinct targets=%d  dups=%d"%(len(set(tg)),len(tg)-len(set(tg))))
print("first 12 slots:")
for i in range(12):
    a=tg[i]; print("  slot%-3d 0x%06x %s"%(i,a," ; ".join("%s %s"%(x[2],x[3]) for x in head(a,12))))
# global thunk census: first insn is jmp rel32
th=0; tot=0; allt=set()
for V in VT:
    for i in range(slots[V]):
        a=dw(V+4*i); tot+=1; allt.add(a)
firstjmp=0; ex=[]
for a in sorted(allt):
    h=head(a,8)
    if h and h[0][2]=="jmp":
        firstjmp+=1
        if len(ex)<6: ex.append((hex(a),h[:2]))
print("[T] distinct slot targets=%d first-insn=jmp=%d (%.2f%%) samples=%s"%(len(allt),firstjmp,100.0*firstjmp/len(allt),ex))
# where do those jmp targets go
tgts=collections.Counter()
for a in sorted(allt):
    o=off(a); 
    if o is None: continue
    # decode only if starts with jmp
    ins=list(md.disasm_lite(data[o:o+8],a))
    if ins and ins[0][2]=="jmp" and ins[0][3].startswith("0x"):
        tgt=int(ins[0][3],16)
        tgts[(tgt in set(allt), secname(tgt))]+=1
print("[T2] jmp-target classes:",dict(tgts))
