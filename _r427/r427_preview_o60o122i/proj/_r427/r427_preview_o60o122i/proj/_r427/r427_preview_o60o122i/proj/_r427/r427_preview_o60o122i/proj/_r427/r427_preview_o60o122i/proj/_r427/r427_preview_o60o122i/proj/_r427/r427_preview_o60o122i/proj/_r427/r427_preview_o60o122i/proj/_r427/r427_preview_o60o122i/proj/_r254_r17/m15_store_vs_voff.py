import struct, pefile, json, collections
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
def decode_at_end(pos,imm):
    """try to decode an instruction ending right after `imm` located at pos (raw offset in blob)."""
    for back in range(2,17):
        w0=pos-back+1
        if w0<0: continue
        va=TV+w0
        try: ins=list(md.disasm(blob[w0:pos+8],va))
        except: ins=[]
        for x in ins:
            if x.address+x.size>TV+pos and x.address<=TV+pos:
                if len(x.operands)<2: continue
                last=x.operands[-1]
                if last.type!=X86_OP_IMM or last.imm!=imm: continue
                # re-encode check
                if not x.bytes or bytes(x.bytes)!=blob[w0:w0+x.size]: continue
                dst=x.operands[0]
                if dst.type!=X86_OP_MEM: return dict(a=x.address,mn=x.mnemonic,op=x.op_str,mem=None,sz=x.size)
                m=dst.mem
                return dict(a=x.address,mn=x.mnemonic,op=x.op_str,
                            mem=dict(base=m.base,index=m.index,scale=m.scale,disp=m.disp),sz=x.size)
    return None
res=[]
storemap=collections.defaultdict(list)
for V in VT:
    pat=struct.pack("<I",V)
    start=0
    while True:
        i=blob.find(pat,start)
        if i<0: break
        start=i+1
        d=decode_at_end(i,V)
        if not d: continue
        storemap[V].append(d)
        res.append((V,d))
print("[1] immediate-form mentions of vtable VAs: %d ; tables with >=1 mention: %d"%(len(res),len(storemap)))
# keep only mov store to memory with base register (object field write)
def isobjstore(d):
    return d["mn"]=="mov" and d["mem"] is not None and d["op"].startswith("dword ptr [")
obj=[(V,d) for V,d in res if isobjstore(d)]
print("[2] dword memory stores with imm=vtableVA: %d over %d tables"%(len(obj),len(set(V for V,_ in obj))))
match=collections.Counter(); exbad=[]
per={}
for V,d in obj:
    voff=TT[V]["voff"]; disp=d["mem"]["disp"]; idx=d["mem"]["index"]; bs=d["mem"]["base"]
    k=(idx==0, disp==voff)
    match[k]+=1
    per.setdefault(V,[]).append((d["a"],disp,voff,bs,idx))
    if disp!=voff and len(exbad)<10:
        exbad.append((hex(V),TT[V]["name"],voff,d["a"],d["op"]))
print("[3] (no-index, disp==voff) split:",dict(match))
tot=len(obj); okc=match[(True,True)]
print("[4] exact agreement disp==COL+4 voff: %d/%d = %.2f%%"%(okc,tot,100.0*okc/tot))
print("[5] mismatches sample:",exbad)
# tables with multiple stores: consistency
multi={V:v for V,v in per.items() if len(v)>1}
print("[6] tables with >=2 imm stores: %d ; of those all disps equal voff: %d"%(
    len(multi), sum(1 for V,v in multi.items() if all(s[1]==TT[V]["voff"] for s in v))))
# voff==0 tables: check disp==0
z=[(V,d) for V,d in obj if TT[V]["voff"]==0]
nz=[(V,d) for V,d in obj if TT[V]["voff"]!=0]
print("[7] voff==0 tables: %d stores ; disp==0: %d ; voff!=0 tables: %d stores ; disp==voff: %d"%(
    len(z),sum(1 for V,d in z if d["mem"]["disp"]==0 and d["mem"]["index"]==0),
    len(nz),sum(1 for V,d in nz if d["mem"]["disp"]==TT[V]["voff"] and d["mem"]["index"]==0)))
# negative control: shuffle voff assignments 1000 times, agreement rate
import random
random.seed(7)
vals=[TT[V]["voff"] for V,_ in obj]
base_rate=okc/tot
cnt=0
for _ in range(1000):
    random.shuffle(vals)
    cnt+=sum(1 for (V,d),v in zip(obj,vals) if d["mem"]["disp"]==v and d["mem"]["index"]==0)
print("[8] negative control: shuffled voff agreement rate = %.4f (vs %.4f observed)"%(cnt/1000.0/tot, base_rate))
json.dump(dict(mentions=len(res),tables=len(storemap),obj=len(obj),objtables=len(set(V for V,_ in obj)),
  match={str(k):v for k,v in match.items()},agree=okc,rate=base_rate,
  shuffled=cnt/1000.0/tot, bad=exbad,
  per={hex(V):v for V,v in per.items()}),open("_r254_r17/m15.json","w"))
