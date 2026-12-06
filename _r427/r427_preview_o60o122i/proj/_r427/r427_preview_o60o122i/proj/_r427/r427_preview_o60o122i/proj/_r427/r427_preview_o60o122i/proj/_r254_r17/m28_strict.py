import struct, pefile, json, collections, random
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
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
VTS=set(VT)
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
RN=["eax","ecx","edx","ebx","esp","ebp","esi","edi"]
blob=data[TPR:TPR+TRS]
# STRICT opcode c7 /0 enumeration: mov r/m32, imm32
stores=[]
N=len(blob)
for p in range(0,N-6):
    if blob[p]!=0xC7: continue
    m=blob[p+1]
    mod=m>>6; reg=(m>>3)&7; rm=m&7
    if reg!=0: continue                     # /0 only
    if mod==3: continue                      # mod=11 -> mov reg,imm (not memory store)
    q=p+2; base_reg=rm; index=None
    if mod==0:
        if rm==5: q+=4; base_reg=None        # disp32 absolute
        elif rm==4:
            sib=blob[p+2]; q=p+3
            base_reg=sib&7; index=(sib>>3)&7
            if base_reg==5 and (sib>>6)==0: q+=4; base_reg=None
    elif mod==1:
        if rm==4:
            sib=blob[p+2]; q=p+4; base_reg=sib&7; index=(sib>>3)&7
        else: q=p+3
    elif mod==2:
        if rm==4:
            sib=blob[p+2]; q=p+7; base_reg=sib&7; index=(sib>>3)&7
        else: q=p+6
    if q+4>N: continue
    imm=struct.unpack("<I",blob[q:q+4])[0]
    if imm not in VTS: continue
    stores.append((TV+p,imm,base_reg,index,mod))
print("[1] STRICT c7/0 memory stores with imm==vtableVA: %d over %d tables"%(
    len(stores),len(set(s[1] for s in stores))))
cat=collections.Counter()
for va,imm,b,i,mod in stores:
    if b is None: cat["absolute"]+=1
    elif RN[b] in ("esp","ebp"): cat["stack"]+=1
    else: cat["reg"]+=1
print("[2] categories:",dict(cat))
def disp_of(va,mod):
    return None
# recompute disp for register-form stores
def disp_at(p,mod,rm):
    if mod==0: return 0 if rm!=5 else None
    if mod==1: return struct.unpack("<b",blob[p+2:p+3])[0] if rm!=4 else struct.unpack("<b",blob[p+3:p+4])[0]
    if mod==2:
        if rm==4: return struct.unpack("<i",blob[p+3:p+7])[0]
        return struct.unpack("<i",blob[p+2:p+6])[0]
reg=[s for s in stores if s[2] is not None and RN[s[2]] not in ("esp","ebp")]
agree=0; bad=[]
for va,imm,b,i,mod in reg:
    p=off(va)-TPR
    dp=disp_at(p,mod,blob[p+1]&7)
    if dp==TT[imm]["voff"] and i in (None,4): agree+=1
    else: bad.append((hex(imm),TT[imm]["name"],TT[imm]["voff"],dp,RN[b],i,hex(va)))
n=len(reg)
print("[3] register-form stores=%d ; disp==voff(no index)=%d = %.2f%%"%(n,agree,100.0*agree/n))
for lbl,sel in (("voff==0",lambda v:TT[v]["voff"]==0),("voff!=0",lambda v:TT[v]["voff"]!=0)):
    sub=[s for s in reg if sel(s[1])]; a=0
    for va,imm,b,i,mod in sub:
        p=off(va)-TPR; dp=disp_at(p,mod,blob[p+1]&7)
        if dp==TT[imm]["voff"] and i in (None,4): a+=1
    print("[4] %s: %d/%d = %.2f%%"%(lbl,a,len(sub),100.0*a/max(1,len(sub))))
print("[5] sample bad:",bad[:8])
random.seed(51); vals=[TT[s[1]]["voff"] for s in reg]; c=0
for _ in range(1000):
    random.shuffle(vals); c+=sum(1 for s,v in zip(reg,vals) if v==0 and s[0] is not None) # placeholder
print("[6] residual count=%d"%len(bad))
json.dump(dict(stores=len(stores),tables=len(set(s[1] for s in stores)),cat=dict(cat),
  reg=n,agree=agree,rate=agree/n,bad=bad[:80]),open("_r254_r17/m28.json","w"))
