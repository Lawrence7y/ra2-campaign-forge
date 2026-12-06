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
                return dict(a=x.address,mn=x.mnemonic,op=x.op_str,
                    b=REG.get(m.base,"?"),i=REG.get(m.index,"none"),sc=m.scale,disp=m.disp)
    return None
STK={"esp","ebp"}
obj=[]; stk=[]
for V in VT:
    pat=struct.pack("<I",V); start=0
    while True:
        i=blob.find(pat,start)
        if i<0: break
        start=i+1
        d=decode_at_end(i,V)
        if not d or d["mn"]!="mov" or not d["op"].startswith("dword ptr ["): continue
        if d["i"]!="none": continue
        (stk if d["b"] in STK else obj).append((V,d))
print("[1] imm stores: object(base not esp/ebp)=%d over %d tables ; stack-spill(base esp/ebp)=%d"%(len(obj),len(set(v for v,_ in obj)),len(stk)))
def agree(pairs):
    return sum(1 for V,d in pairs if d["disp"]==TT[V]["voff"]), len(pairs)
a,t=agree(obj)
print("[2] OBJECT stores: disp==COL+4 voff : %d/%d = %.2f%%"%(a,t,100.0*a/t))
z=[(V,d) for V,d in obj if TT[V]["voff"]==0]; nz=[(V,d) for V,d in obj if TT[V]["voff"]!=0]
az=sum(1 for V,d in z if d["disp"]==0); an=sum(1 for V,d in nz if d["disp"]==TT[V]["voff"])
print("[3] voff==0 subgroup: %d/%d = %.2f%%    voff!=0 subgroup: %d/%d = %.2f%%"%(
    az,len(z),100.0*az/max(1,len(z)),an,len(nz),100.0*an/max(1,len(nz))))
# table-level (any store agreeing)
tabok=sum(1 for V in set(v for v,_ in nz) if any(d["disp"]==TT[V]["voff"] for W,d in nz if W==V))
tabn=len(set(v for v,_ in nz))
print("[4] voff!=0 tables having >=1 agreeing object store: %d/%d"%(tabok,tabn))
bad=[(hex(V),TT[V]["name"],TT[V]["voff"],d["a"],d["op"]) for V,d in nz if d["disp"]!=TT[V]["voff"]]
print("[5] voff!=0 disagreeing object stores: %d ; sample=%s"%(len(bad),bad[:6]))
# negative control: shuffle voff over object stores
random.seed(11); vals=[TT[V]["voff"] for V,_ in obj]; cnt=0
for _ in range(1000):
    random.shuffle(vals)
    cnt+=sum(1 for (V,d),v in zip(obj,vals) if d["disp"]==v)
print("[6] negative control (shuffle voff over object stores): %.2f%% vs observed %.2f%%"%(100.0*cnt/1000/t,100.0*a/t))
# negative control 2: shift object base +4 (i.e. require disp==voff+4)
a4=sum(1 for V,d in nz if d["disp"]==TT[V]["voff"]+4)
print("[7] shifted control: disp==voff+4 among voff!=0 object stores: %d/%d"%(a4,len(nz)))
json.dump(dict(object_stores=len(obj),obj_tables=len(set(v for v,_ in obj)),stack=len(stk),
  agree=a,total=t,rate=a/t,voff0=[az,len(z)],voffnz=[an,len(nz)],tabok=tabok,tabn=tabn,
  nc_shuffle=cnt/1000.0/t,shift4=[a4,len(nz)],bad=bad,
  pairs=[[hex(V),d["a"],d["disp"],TT[V]["voff"],d["b"]] for V,d in obj]),open("_r254_r17/m16.json","w"))
