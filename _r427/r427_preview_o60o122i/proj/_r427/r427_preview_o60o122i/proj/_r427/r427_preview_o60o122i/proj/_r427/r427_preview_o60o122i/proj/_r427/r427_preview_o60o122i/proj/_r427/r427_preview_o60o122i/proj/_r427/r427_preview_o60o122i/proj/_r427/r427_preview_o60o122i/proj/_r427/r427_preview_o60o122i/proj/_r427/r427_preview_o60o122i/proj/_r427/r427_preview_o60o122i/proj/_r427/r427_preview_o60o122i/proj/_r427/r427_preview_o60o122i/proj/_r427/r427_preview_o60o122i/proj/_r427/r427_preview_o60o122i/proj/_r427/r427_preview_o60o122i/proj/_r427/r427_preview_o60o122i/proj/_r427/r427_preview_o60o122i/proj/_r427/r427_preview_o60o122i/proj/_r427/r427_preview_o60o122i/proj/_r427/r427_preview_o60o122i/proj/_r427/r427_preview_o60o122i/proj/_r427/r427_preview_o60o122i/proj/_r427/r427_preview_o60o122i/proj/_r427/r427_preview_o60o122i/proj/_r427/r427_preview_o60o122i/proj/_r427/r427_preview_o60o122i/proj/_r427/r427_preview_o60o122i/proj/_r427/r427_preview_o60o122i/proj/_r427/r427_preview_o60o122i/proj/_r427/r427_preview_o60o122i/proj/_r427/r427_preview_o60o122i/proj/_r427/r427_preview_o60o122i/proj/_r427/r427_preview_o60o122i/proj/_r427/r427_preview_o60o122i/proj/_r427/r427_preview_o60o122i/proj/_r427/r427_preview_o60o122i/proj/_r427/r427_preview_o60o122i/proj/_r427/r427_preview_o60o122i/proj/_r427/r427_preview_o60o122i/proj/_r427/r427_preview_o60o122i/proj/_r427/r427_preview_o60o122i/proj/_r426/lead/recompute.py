#!/usr/bin/env python3
"""R426 main-session independent recompute. Run once. No backticks in evidence."""
import hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
EXP="73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ok=0; fail=0
def chk(name, got, want):
    global ok,fail
    st = "PASS" if got==want else "FAIL"
    if st=="PASS": ok+=1
    else: fail+=1
    print("[%s] %s got=%r want=%r"%(st,name,got,want))
    return st=="PASS"

h=hashlib.sha256()
with open(EXE,"rb") as f:
    for c in iter(lambda:f.read(1<<20),b""): h.update(c)
SHA=h.hexdigest()
chk("EXE sha256",SHA,EXP)

pe=pefile.PE(EXE,fast_load=True)
IB=int(pe.OPTIONAL_HEADER.ImageBase)
secs={}
for s in pe.sections:
    nm=s.Name.decode("utf-8","replace").rstrip("\x00")
    secs[nm]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData)
chk("ImageBase",hex(IB),"0x400000")
tva,tvs,trp,trs=secs[".text"]
chk(".text VA",hex(tva),"0x401000")
chk(".text VSZ",hex(tvs),"0x3df38d")

with open(EXE,"rb") as f:
    f.seek(trp); td=f.read(trs)
    f.seek(secs[".rdata"][2]); rd=f.read(secs[".rdata"][3])

def va2off(va):
    for nm,(va0,vsz,rp,rsz) in secs.items():
        if va0<=va<va0+max(vsz,rsz):
            o=rp+(va-va0)
            return o
    return None

def dword_at(va):
    o=va2off(va)
    if o is None: return None
    with open(EXE,"rb") as f:
        f.seek(o); b=f.read(4)
    return struct.unpack("<I",b)[0] if len(b)==4 else None

# raw E8 scan across entire .text raw (not alignment dependent)
sites_a9d0=[]; sites_ae10=[]; sites_af10=[]
for i in range(len(td)-4):
    if td[i]!=0xE8: continue
    rel=struct.unpack_from("<i",td,i+1)[0]
    src=tva+i; tgt=src+5+rel
    if tgt==0x47a9d0: sites_a9d0.append(src)
    elif tgt==0x47ae10: sites_ae10.append(src)
    elif tgt==0x47af10: sites_af10.append(src)
chk("call sites ->0x47a9d0 count",len(sites_a9d0),13)
chk("call sites ->0x47ae10 count",len(sites_ae10),7)
chk("call sites ->0x47af10 count",len(sites_af10),21)
chk("site0 a9d0",hex(sites_a9d0[0]),"0x764a33")
chk("site12 a9d0",hex(sites_a9d0[12]),"0x77a0f7")
chk("0x47a9e9 among ae10 sites",0x47a9e9 in sites_ae10,True)

# dword table at 0x7e1668
tbl=[dword_at(0x7e1668+4*i) for i in range(20)]
want=[0x401950,0x401940,0x47ae10,0x65d150,0x65d190,0x431f10,0x431f30,0x47aab0,
      0x47af10,0x4322a0,0x4324b0,0x4325a0,0x432050,0x4325c0,0x65d1f0,0x65d240,
      0x65ca70,0x7fa590,0x4019a0,0x401940]
chk("table 20 dwords",tbl,want)

def in_text(va): return tva<=va<tva+tvs
ntext=sum(1 for v in tbl if v is not None and in_text(v))
chk("table .text count",ntext,19)
# E8 target membership by raw scan (correct method)
all_tgts=set()
for i in range(len(td)-4):
    if td[i]==0xE8:
        rel=struct.unpack_from("<i",td,i+1)[0]
        all_tgts.add(tva+i+5+rel)
hits=[(i,v) for i,v in enumerate(tbl) if v in all_tgts]
chk("table E8-target hits count (raw scan)",len(hits),13)
print("  hits (raw E8 scan):",[(i,hex(v)) for i,v in hits])
chk("0x47ae10 is E8 target",0x47ae10 in all_tgts,True)
chk("0x47af10 is E8 target",0x47af10 in all_tgts,True)

# small-window detail disasm checks
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n):
    o=va2off(va)
    with open(EXE,"rb") as f:
        f.seek(o); b=f.read(n)
    return [(i.address,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(b,va)]
win=dis(0x47a9d0,0x30)
chk("0x47a9d0 insn count to ret",len([x for x in win if x[1]!='nop']),12)
by={x[0]:x for x in win}
chk("0x47a9e9 call",(by[0x47a9e9][1],by[0x47a9e9][2]),("call","0x47ae10"))
chk("0x47a9e3 bytes",bytes(by[0x47a9e3][3]).hex(),"c70668167e00")
chk("0x47a9ee bytes",bytes(by[0x47a9ee][3]).hex(),"8bc6")
w2=dis(0x47af10,0x40)
b2={x[0]:x for x in w2}
chk("call [eax+0x40] bytes at 0x47af2a",bytes(b2[0x47af2a][3]).hex(),"ff5040")
chk("call [edx+8] bytes at 0x47af42",bytes(b2[0x47af42][3]).hex(),"ff5208")
chk("mov eax,[esi] at 0x47af22",bytes(b2[0x47af22][3]).hex(),"8b06")
chk("mov edx,[esi] at 0x47af3d",bytes(b2[0x47af3d][3]).hex(),"8b16")

# wrong-anchor controls
chk("wrong anchor 0x47a9d1 not call",by[0x47a9d1][1],"mov")
def word_at(va):
    o=va2off(va)
    with open(EXE,"rb") as f: f.seek(o); return struct.unpack("<H",f.read(2))[0]
chk("0x7e1669 word",word_at(0x7e1669),0x4019)
chk("0x7e1669 not c706",word_at(0x7e1669)==0x06c7,False)

print("TOTAL PASS=%d FAIL=%d"%(ok,fail))
sys.exit(0 if fail==0 else 1)
