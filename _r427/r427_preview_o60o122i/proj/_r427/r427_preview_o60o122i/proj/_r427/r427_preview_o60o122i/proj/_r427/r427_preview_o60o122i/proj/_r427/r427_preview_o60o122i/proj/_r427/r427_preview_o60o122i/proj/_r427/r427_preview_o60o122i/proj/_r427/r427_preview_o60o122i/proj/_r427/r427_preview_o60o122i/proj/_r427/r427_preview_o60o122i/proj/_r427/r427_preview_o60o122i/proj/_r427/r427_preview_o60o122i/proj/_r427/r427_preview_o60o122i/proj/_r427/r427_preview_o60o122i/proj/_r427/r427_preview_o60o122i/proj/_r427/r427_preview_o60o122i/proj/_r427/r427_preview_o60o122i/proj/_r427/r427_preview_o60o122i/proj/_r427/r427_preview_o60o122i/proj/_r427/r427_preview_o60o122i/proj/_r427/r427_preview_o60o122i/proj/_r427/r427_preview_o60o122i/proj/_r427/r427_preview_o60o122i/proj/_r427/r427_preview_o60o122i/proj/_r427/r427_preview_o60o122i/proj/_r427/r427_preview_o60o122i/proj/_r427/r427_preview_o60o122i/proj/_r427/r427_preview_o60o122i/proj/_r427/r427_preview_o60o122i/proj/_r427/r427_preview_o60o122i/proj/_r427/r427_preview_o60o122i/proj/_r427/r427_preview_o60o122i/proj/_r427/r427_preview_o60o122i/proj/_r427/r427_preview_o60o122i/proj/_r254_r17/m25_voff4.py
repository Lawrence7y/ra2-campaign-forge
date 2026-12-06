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
REG={X86_REG_EAX:"eax",X86_REG_EBX:"ebx",X86_REG_ECX:"ecx",X86_REG_EDX:"edx",X86_REG_ESI:"esi",X86_REG_EDI:"edi",X86_REG_ESP:"esp",X86_REG_EBP:"ebp"}
def dec(pos,imm):
    for back in range(2,17):
        w0=pos-back+1
        if w0<0: continue
        try: ins=list(md.disasm(blob[w0:pos+8],TV+w0))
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
# collect stores of voff==4 tables with disp==0 -> check ordering: is a voff==12/8 store nearby in same function?
vo4=[V for V in VT if TT[V]["voff"]==4]
print("[1] voff==4 tables=%d ; slots dist=%s"%(len(vo4),dict(collections.Counter(TT[V]["slots"] for V in vo4))))
# for 200 random voff==4 tables, list all their imm stores (all voff groups in same ctor)
import random
random.seed(5); samp=random.sample(sorted(vo4),8)
for V in samp:
    nm=TT[V]["name"]; grp=[W for W in VT if TT[W]["name"]==nm]
    print("  class %s"%nm)
    for W in sorted(grp):
        pat=struct.pack("<I",W); s=0; hits=[]
        while True:
            i=blob.find(pat,s)
            if i<0: break
            s=i+1
            d=dec(i,W)
            if d and d["mn"]=="mov" and d["op"].startswith("dword ptr [") and d["i"]=="none" and d["b"] not in ("esp","ebp","abs"):
                hits.append((d["a"],d["disp"]))
        print("     V=0x%06x voff=%-3d stores=%s"%(W,TT[W]["voff"],[(hex(a),dp) for a,dp in hits[:4]]))
# measure: within a class group, are the store sites for different voffs in the SAME function (address proximity <0x400)?
same=diff=0
for nm in set(TT[V]["name"] for V in VT):
    grp=[W for W in VT if TT[W]["name"]==nm]
    if len(grp)<2: continue
    sites={}
    for W in grp:
        pat=struct.pack("<I",W); s=0; hs=[]
        while True:
            i=blob.find(pat,s)
            if i<0: break
            s=i+1
            d=dec(i,W)
            if d and d["mn"]=="mov" and d["op"].startswith("dword ptr [") and d["b"] not in ("esp","ebp","abs"):
                hs.append(d["a"])
        sites[W]=sorted(hs)
    nz=[W for W in grp if TT[W]["voff"]!=0]
    zz=[W for W in grp if TT[W]["voff"]==0]
    if not nz or not zz: continue
    for W in nz:
        if not sites[W] or not sites[zz[0]]: continue
        if min(abs(a-b) for a in sites[W] for b in sites[zz[0]])<0x400: same+=1
        else: diff+=1
print("[2] secondary store site within 0x400 of its primary store site: %d ; farther: %d"%(same,diff))
