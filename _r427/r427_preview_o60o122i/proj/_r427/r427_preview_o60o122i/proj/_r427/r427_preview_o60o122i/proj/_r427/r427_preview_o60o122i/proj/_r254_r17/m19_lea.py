import struct, pefile, json, collections, random, re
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
def decode_at_end(pos,imm):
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
                dst=x.operands[0]
                if dst.type!=X86_OP_MEM: return None
                m=dst.mem
                return dict(a=x.address,mn=x.mnemonic,op=x.op_str,b=REG.get(m.base,"?"),
                            i=REG.get(m.index,"none"),disp=m.disp,size=w0)
    return None
def backscan(va_store, reg, window=64):
    """look back within `window` bytes for lea reg,[obj+disp] and return disp; stop at ret/jmp/call"""
    o0=max(0, off(va_store)-window)
    o=off(va_store)
    body=data[o0:o]
    try: ins=list(md.disasm(body, va_store-(o-o0)))
    except: return None
    for x in reversed(ins):
        if x.mnemonic in ("ret","retn","jmp"):
            return None
        if x.mnemonic=="call":
            continue
        if len(x.operands)>=2 and x.operands[0].type==X86_OP_REG and REG.get(x.operands[0].reg)=="reg":
            return None
        if x.operands and x.operands[0].type==X86_OP_REG and REG.get(x.operands[0].reg)==reg:
            if x.mnemonic=="lea" and len(x.operands)==2 and x.operands[1].type==X86_OP_MEM:
                m=x.operands[1].mem
                if m.index==0: return (m.disp, x.address, x.op_str)
            if x.mnemonic=="mov" and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
                return None
    return None
obj=[]
for V in VT:
    pat=struct.pack("<I",V); start=0
    while True:
        i=blob.find(pat,start)
        if i<0: break
        start=i+1
        d=decode_at_end(i,V)
        if not d or d["mn"]!="mov" or not d["op"].startswith("dword ptr [") or d["i"]!="none": continue
        if d["b"] in ("esp","ebp"): continue
        obj.append((V,d))
print("[1] object stores=%d over %d tables"%(len(obj),len(set(v for v,_ in obj))))
direct=0; viaL=0; none=0; res=[]
for V,d in obj:
    voff=TT[V]["voff"]
    if d["disp"]==voff: direct+=1; res.append((V,d,"direct",d["disp"])); continue
    b=backscan(d["a"],d["b"])
    if b and b[0]==voff: viaL+=1; res.append((V,d,"lea",b[0])); continue
    none+=1; res.append((V,d,"none",None))
n=len(obj)
print("[2] direct [reg+voff]=%d ; via lea reg,[obj+voff]=%d ; unexplained=%d ; TOTAL explained=%d/%d = %.2f%%"%(
    direct,viaL,none,direct+viaL,n,100.0*(direct+viaL)/n))
# per-subgroup
for lbl,sel in (("voff==0",lambda V:TT[V]["voff"]==0),("voff!=0",lambda V:TT[V]["voff"]!=0)):
    sub=[(V,d,k,x) for V,d,k,x in res if sel(V)]
    ok=sum(1 for s in sub if s[2]!="none")
    print("[3] %s: %d/%d = %.2f%% (direct %d, lea %d)"%(lbl,ok,len(sub),100.0*ok/max(1,len(sub)),
        sum(1 for s in sub if s[2]=="direct"),sum(1 for s in sub if s[2]=="lea")))
# unexplained list
un=[s for s in res if s[2]=="none"]
print("[4] unexplained %d ; sample:"%len(un))
cnt=collections.Counter()
for V,d,k,x in un:
    cnt[(TT[V]["voff"],d["disp"],d["b"])]+=1
for (vo,di,b),c in cnt.most_common(10):
    print("     voff=%-6d disp=%-6d base=%-4s x%d"%(vo,di,b,c))
# negative control: shuffle voff among object stores
random.seed(23); vals=[TT[V]["voff"] for V,_ in obj]; c1=c2=0
for _ in range(1000):
    random.shuffle(vals)
    c1+=sum(1 for (V,d),v in zip(obj,vals) if d["disp"]==v)
print("[5] negative control A (shuffle voff, direct rule): %.2f%% vs observed direct %.2f%%"%(100.0*c1/1000/n,100.0*direct/n))
# negative control B: shifted target voff+4 with both rules
res2=[]
for V,d in obj:
    t=TT[V]["voff"]+4
    ok = d["disp"]==t
    if not ok:
        b=backscan(d["a"],d["b"]); ok = bool(b and b[0]==t)
    res2.append(ok)
print("[6] negative control B (target voff+4, both rules): %d/%d = %.2f%%"%(sum(res2),n,100.0*sum(res2)/n))
json.dump(dict(stores=n,tables=len(set(v for v,_ in obj)),direct=direct,lea=viaL,none=none,
  rate=(direct+viaL)/n, ncA=c1/1000/n, ncB=sum(res2)/n,
  unexplained=[[hex(V),TT[V]["name"],TT[V]["voff"],d["a"],d["op"]] for V,d,k,x in un][:40]),
  open("_r254_r17/m19.json","w"))
