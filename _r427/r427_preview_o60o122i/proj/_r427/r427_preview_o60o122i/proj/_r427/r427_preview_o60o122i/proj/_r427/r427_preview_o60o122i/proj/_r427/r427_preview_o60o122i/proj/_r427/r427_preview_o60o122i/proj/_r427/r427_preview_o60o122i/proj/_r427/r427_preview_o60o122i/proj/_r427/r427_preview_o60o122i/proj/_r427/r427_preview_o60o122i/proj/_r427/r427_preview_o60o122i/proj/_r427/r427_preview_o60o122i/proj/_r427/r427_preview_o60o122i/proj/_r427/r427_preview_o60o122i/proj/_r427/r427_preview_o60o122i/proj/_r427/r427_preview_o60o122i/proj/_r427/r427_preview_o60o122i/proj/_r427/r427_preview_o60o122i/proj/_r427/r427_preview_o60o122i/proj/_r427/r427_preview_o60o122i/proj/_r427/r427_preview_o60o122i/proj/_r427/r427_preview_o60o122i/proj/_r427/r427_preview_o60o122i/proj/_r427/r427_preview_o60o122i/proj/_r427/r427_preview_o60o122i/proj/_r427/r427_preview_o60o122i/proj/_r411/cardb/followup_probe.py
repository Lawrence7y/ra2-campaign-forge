#!/usr/bin/env python3
# R411 Card B follow-up: value sources at write sites, non-E8 anchors, extra write patterns
import json, os, struct, hashlib, collections
import pefile, capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r411/cardb"
raw = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sec = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"][0]
TVA = IB + sec.VirtualAddress
TRAW = sec.PointerToRawData
TSIZE = sec.SizeOfRawData
TB = raw[TRAW:TRAW+TSIZE]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

def va2off(va):
    rva = va - IB
    for s in pe.sections:
        vsz = getattr(s, "Misc_VirtualSize", 0)
        lo, hi = s.VirtualAddress, max(vsz, s.SizeOfRawData)
        if lo <= rva < lo + hi:
            return s.PointerToRawData + (rva - lo)
    return None

def fmt_op(op, i):
    if op.type == X86_OP_REG: return "reg:"+i.reg_name(op.reg)
    if op.type == X86_OP_IMM: return "imm:0x%x"%(op.imm&0xffffffff)
    if op.type == X86_OP_MEM:
        m=op.mem; parts=[]
        if m.base: parts.append(i.reg_name(m.base))
        if m.index: parts.append(i.reg_name(m.index)+("*%d"%m.scale if m.scale>1 else ""))
        if m.disp: parts.append(("0x%x"%(m.disp&0xffffffff)) if m.disp>0 else ("-0x%x"%(-m.disp)))
        return "mem:["+("+".join(parts if parts else ["0"]))+"]"
    return "?"

def aligned_disasm(va_target, before=40, after=12, max_back=256):
    off = va2off(va_target)
    rel = off - TRAW
    for back in range(1, min(max_back, rel)+1):
        st = rel-back
        cand = list(md.disasm(TB[st:st+back+before+after+64], TVA+st))
        idx = next((k for k,x in enumerate(cand) if x.address==va_target), None)
        if idx is not None:
            return [{"va":"0x%x"%i.address,"bytes":i.bytes.hex(),"asm":i.mnemonic+" "+i.op_str,
                     "ops":[fmt_op(o,i) for o in i.operands]} for i in cand[max(0,idx-before):idx+1+after]]
    return []

out = {"write_site_contexts":{}, "non_e8_anchor_analysis":{}, "extra_write_patterns":{}}

# ---- 1. big contexts at 4 write sites ----
for va in [0x52d9de,0x685231,0x688109,0x68ace9]:
    seq = aligned_disasm(va, before=40, after=10)
    out["write_site_contexts"]["0x%x"%va] = seq
    print("\n=== SITE 0x%x context (%d insns) ==="%(va,len(seq)))
    for x in seq:
        mark = ">>" if int(x["va"],16)==va else "  "
        print(mark, x["va"], x["bytes"], x["asm"], x["ops"])

# ---- 2. categorize 27 non-E8-first anchors ----
MOV_PAT = b"\xb9\x10\x3d\xa8\x00"
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
non_e8 = []
p=0
while True:
    i = TB.find(MOV_PAT,p)
    if i<0: break
    va=TVA+i
    win=TB[i+5:i+5+32]
    ins=[]
    for q in md_lite.disasm(win,va+5):
        b=bytes(q.bytes)
        ins.append({"va":"0x%x"%q.address,"bytes":b.hex(),"asm":q.mnemonic+" "+q.op_str,
                    "is_e8":b[:1]==b"\xe8"})
    if ins and not ins[0]["is_e8"]:
        non_e8.append({"anchor":"0x%x"%va,"first_6":ins[:6]})
    p=i+1
out["non_e8_anchor_analysis"]={"count":len(non_e8),"anchors":non_e8}
print("\n=== NON-E8-FIRST ANCHORS: %d ==="%len(non_e8))
for a in non_e8:
    print(a["anchor"], " | ".join(x["asm"] for x in a["first_6"]))

# ---- 3. extra direct-write patterns to absolute 0xa83d4c (wider net) ----
addr = b"\x4c\x3d\xa8\x00"
EXTRA = {
  "88_05_mov_abs_al": b"\x88\x05"+addr,
  "89_1d_ebx": b"\x89\x1d"+addr,
  "89_2d_ebp": b"\x89\x2d"+addr,
  "a3_eax": b"\xa3"+addr,
  "c7_05_imm32": b"\xc7\x05"+addr,
  "ff_05_inc": b"\xff\x05"+addr,
  "ff_0d_dec": b"\xff\x0d"+addr,
  "01_05_add": b"\x01\x05"+addr,
  "29_05_sub": b"\x29\x05"+addr,
  "f0_89_1d_lock_mov": b"\xf0\x89\x1d"+addr,
}
extra_out={}
for n,p in EXTRA.items():
    hs=[];q=0
    while True:
        k=TB.find(p,q)
        if k<0:break
        hs.append("0x%x"%(TVA+k));q=k+1
    extra_out[n]={"count":len(hs),"vas":hs}
    print("EXTRA",n,len(hs),hs[:6])
out["extra_write_patterns"]=extra_out

with open(os.path.join(OUT,"followup_evidence.json"),"w") as f:
    json.dump(out,f,indent=2,ensure_ascii=False)
print("\nWROTE followup_evidence.json")
