import struct, pefile, json, collections, random
from capstone import *
from capstone.x86 import *
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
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
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
blob=data[TPR:TPR+TRS]
REG={X86_REG_EAX:"eax",X86_REG_EBX:"ebx",X86_REG_ECX:"ecx",X86_REG_EDX:"edx",X86_REG_ESI:"esi",
     X86_REG_EDI:"edi",X86_REG_ESP:"esp",X86_REG_EBP:"ebp"}
def dec(pos,imm):
    for back in range(2,17):
        w0=pos-back+1
        if w0<0: continue
        va=TV+w0
        try: ins=list(md.disasm(blob[w0:pos+8],va))
        except: ins=[]
        for x in ins:
            if x.address<=TV+pos<x.address+x.size:
                if len(x.operands)<2: continue
                last=x.operands[-1]
                if last.type!=X86_OP_IMM or last.imm!=imm: continue
                if not x.bytes or bytes(x.bytes)!=blob[w0:w0+x.size]: continue
                d=x.operands[0]
                if d.type!=X86_OP_MEM: return None
                m=d.mem
                return dict(a=x.address,mn=x.mnemonic,op=x.op_str,b=REG.get(m.base,"abs"),
                            i=REG.get(m.index,"none"),disp=m.disp)
    return None
cat=collections.Counter(); reg=[]
for V in VT:
    pat=struct.pack("<I",V); s=0
    while True:
        i=blob.find(pat,s)
        if i<0: break
        s=i+1
        d=dec(i,V)
        if not d or d["mn"]!="mov" or not d["op"].startswith("dword ptr [") or d["i"]!="none": continue
        if d["b"] in ("esp","ebp"): cat["stack"]+=1
        elif d["b"]=="abs": cat["absolute"]+=1
        else: cat["reg"]+=1; reg.append((V,d))
print("[1] imm-store categories:",dict(cat))
n=len(reg); a=sum(1 for V,d in reg if d["disp"]==TT[V]["voff"])
print("[2] register-based stores=%d ; disp==voff: %d = %.2f%%"%(n,a,100.0*a/n))
nz=[(V,d) for V,d in reg if TT[V]["voff"]!=0]; z0=[(V,d) for V,d in reg if TT[V]["voff"]==0]
az=sum(1 for V,d in z0 if d["disp"]==0); an=sum(1 for V,d in nz if d["disp"]==TT[V]["voff"])
print("[3] voff==0: %d/%d=%.2f%% ; voff!=0: %d/%d=%.2f%%"%(az,len(z0),100.0*az/len(z0),an,len(nz),100.0*an/len(nz)))
random.seed(41); vals=[TT[V]["voff"] for V,_ in reg]; c=0
for _ in range(1000):
    random.shuffle(vals); c+=sum(1 for (V,d),v in zip(reg,vals) if d["disp"]==v)
print("[4] NC shuffle: %.2f%% vs observed %.2f%%"%(100.0*c/1000/n,100.0*a/n))
# absolute stores: do they target .data globals and are they vptr writes into singleton objects?
ab=[(V,d) for V in VT for d in []]  # placeholder
print("[5] absolute-form count from [1]:",cat["absolute"])
# residual list
res=[(hex(V),TT[V]["name"],TT[V]["voff"],d["disp"],d["b"],d["op"]) for V,d in reg if d["disp"]!=TT[V]["voff"]]
print("[6] residuals=%d"%len(res))
cnt=collections.Counter((r[2],r[3]) for r in res)
print("[7] residual (voff,disp) top:",cnt.most_common(8))
json.dump(dict(cat=dict(cat),reg=n,agree=a,rate=a/n,z0=[az,len(z0)],nz=[an,len(nz)],
  nc=c/1000/n,res=res[:60]),open("_r254_r17/m24.json","w"))
