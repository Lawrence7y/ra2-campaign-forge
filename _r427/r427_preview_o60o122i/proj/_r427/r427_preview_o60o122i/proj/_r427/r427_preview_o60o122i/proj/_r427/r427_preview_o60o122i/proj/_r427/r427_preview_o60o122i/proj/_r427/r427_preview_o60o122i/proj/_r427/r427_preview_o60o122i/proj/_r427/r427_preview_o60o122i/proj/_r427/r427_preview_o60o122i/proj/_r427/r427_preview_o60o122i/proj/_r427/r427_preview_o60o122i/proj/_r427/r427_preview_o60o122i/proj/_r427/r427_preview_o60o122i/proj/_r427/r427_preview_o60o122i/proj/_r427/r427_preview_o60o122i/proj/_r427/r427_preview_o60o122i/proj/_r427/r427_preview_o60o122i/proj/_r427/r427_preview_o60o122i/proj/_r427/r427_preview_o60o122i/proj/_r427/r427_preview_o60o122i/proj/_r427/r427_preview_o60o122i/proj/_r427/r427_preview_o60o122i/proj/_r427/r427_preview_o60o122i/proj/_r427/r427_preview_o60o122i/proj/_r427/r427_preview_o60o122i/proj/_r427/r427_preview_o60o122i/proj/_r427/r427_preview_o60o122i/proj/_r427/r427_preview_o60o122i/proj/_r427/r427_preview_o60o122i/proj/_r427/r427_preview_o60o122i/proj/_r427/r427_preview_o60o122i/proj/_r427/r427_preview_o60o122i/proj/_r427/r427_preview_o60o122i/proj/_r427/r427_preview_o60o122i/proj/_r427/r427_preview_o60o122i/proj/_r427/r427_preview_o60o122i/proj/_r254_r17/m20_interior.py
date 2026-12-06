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
                return dict(a=x.address,mn=x.mnemonic,op=x.op_str,b=REG.get(m.base,"?"),
                            i=REG.get(m.index,"none"),disp=m.disp,w0=w0)
    return None
def interior_delta(va_store, reg, window=48):
    """return delta such that base reg == object + delta, from a lea reg,[X+delta] / add reg,delta
       or None; also detect 'mov reg,[reg+0]' etc. as opaque."""
    o=off(va_store); o0=max(0,o-window)
    try: ins=list(md.disasm(data[o0:o], va_store-(o-o0)))
    except: return None
    for x in reversed(ins):
        if x.mnemonic in ("ret","retn","jmp"): return None
        if not x.operands or x.operands[0].type!=X86_OP_REG: continue
        if REG.get(x.operands[0].reg)!=reg: continue
        if x.mnemonic=="lea" and len(x.operands)==2 and x.operands[1].type==X86_OP_MEM:
            m=x.operands[1].mem
            if m.index==0: return (m.disp, "lea", x.address, x.op_str)
            return None
        if x.mnemonic=="add" and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            return (x.operands[1].imm, "add", x.address, x.op_str)
        if x.mnemonic=="mov" and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            return None
        if x.mnemonic=="push" or x.mnemonic=="pop":
            return None
        if x.mnemonic in ("sub","and","or","xor","mov","movzx","movsx","inc","dec","neg","not","shl","shr","sar"):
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
r1=r2=r3=other=0; ex=[]
for V,d in obj:
    voff=TT[V]["voff"]
    if d["disp"]==voff: r1+=1; continue
    ig=interior_delta(d["a"], d["b"])
    if ig is not None:
        delta=ig[0]
        if d["disp"]+delta==voff: r2+=1; continue
        if d["disp"]==voff-delta: r3+=1; continue
    other+=1
    if len(ex)<8: ex.append((hex(V),TT[V]["name"],voff,d["disp"],d["b"],d["a"],d["op"],ig))
n=len(obj)
print("[1] object stores=%d"%n)
print("[2] rule A direct  disp==voff           : %d (%.2f%%)"%(r1,100.0*r1/n))
print("[3] rule B interior disp+delta==voff    : %d (%.2f%%)"%(r2,100.0*r2/n))
print("[4] rule C interior disp==voff-delta    : %d (%.2f%%)"%(r3,100.0*r3/n))
print("[5] unexplained: %d (%.2f%%)"%(other,100.0*other/n))
print("[6] explained total: %d/%d = %.2f%%"%(r1+r2+r3,n,100.0*(r1+r2+r3)/n))
print("[7] samples unexplained:",ex)
# subgroup report
for lbl,sel in (("voff==0",lambda V:TT[V]["voff"]==0),("voff!=0",lambda V:TT[V]["voff"]!=0)):
    a=b=c=o_=0
    for V,d in obj:
        if not sel(V): continue
        voff=TT[V]["voff"]
        if d["disp"]==voff: a+=1; continue
        ig=interior_delta(d["a"],d["b"])
        if ig is not None and d["disp"]+ig[0]==voff: b+=1; continue
        if ig is not None and d["disp"]==voff-ig[0]: c+=1; continue
        o_+=1
    tt=a+b+c+o_
    print("[8] %s: A=%d B=%d C=%d unexp=%d ; explained %.2f%% of %d"%(lbl,a,b,c,o_,100.0*(a+b+c)/tt,tt))
# negative control: target voff+4
ncA=ncB=0
for V,d in obj:
    t=TT[V]["voff"]+4
    if d["disp"]==t: ncA+=1; continue
    ig=interior_delta(d["a"],d["b"])
    if ig is not None and d["disp"]+ig[0]==t: ncB+=1
print("[9] negative control (target=voff+4): A=%d B=%d => %.2f%% vs observed %.2f%%"%(
    ncA,ncB,100.0*(ncA+ncB)/n,100.0*(r1+r2+r3)/n))
json.dump(dict(stores=n,A=r1,B=r2,C=r3,unexp=other,rate=(r1+r2+r3)/n,ncA=ncA,ncB=ncB,
  ex=[[e[0],e[1],e[2],e[3],e[4],e[5],e[6]] for e in ex]),open("_r254_r17/m20.json","w"))
