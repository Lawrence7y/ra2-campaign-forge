#!/usr/bin/env python3
# R411 Card B: item-source anchoring + exhaustive near-field write scan + window hashes
import json, os, hashlib
import pefile, capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

EXE="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT="/home/t628/projects/ra2-campaign-forge/_r411/cardb"
raw=open(EXE,"rb").read()
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
sec=[s for s in pe.sections if s.Name.rstrip(b"\x00")==b".text"][0]
TVA=IB+sec.VirtualAddress; TRAW=sec.PointerToRawData; TSIZE=sec.SizeOfRawData
TB=raw[TRAW:TRAW+TSIZE]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True

def va2off(va):
    rva=va-IB
    for s in pe.sections:
        vsz=getattr(s,"Misc_VirtualSize",0)
        if s.VirtualAddress<=rva<s.VirtualAddress+max(vsz,s.SizeOfRawData):
            return s.PointerToRawData+(rva-s.VirtualAddress)
    return None

def fo(op,i):
    if op.type==X86_OP_REG:return "reg:"+i.reg_name(op.reg)
    if op.type==X86_OP_IMM:return "imm:0x%x"%(op.imm&0xffffffff)
    if op.type==X86_OP_MEM:
        m=op.mem;p=[]
        if m.base:p.append(i.reg_name(m.base))
        if m.index:p.append(i.reg_name(m.index)+("*%d"%m.scale if m.scale>1 else ""))
        if m.disp:p.append(("0x%x"%(m.disp&0xffffffff)) if m.disp>0 else ("-0x%x"%(-m.disp)))
        return "mem:["+("+".join(p if p else ["0"]))+"]"
    return "?"

def aligned(va,before=48,after=12,max_back=512):
    off=va2off(va); rel=off-TRAW
    for back in range(1,min(max_back,rel)+1):
        st=rel-back
        cand=list(md.disasm(TB[st:st+back+before+after+128],TVA+st))
        idx=next((k for k,x in enumerate(cand) if x.address==va),None)
        if idx is not None:
            return [{"va":"0x%x"%i.address,"bytes":i.bytes.hex(),"asm":i.mnemonic+" "+i.op_str,
                     "ops":[fo(o,i) for o in i.operands]}
                    for i in cand[max(0,idx-before):idx+1+after]], rel-st
    return [],None

sha=lambda b:hashlib.sha256(b).hexdigest()
result={"item_source":{},"window_hashes":{},"offset":{},"exhaustive_writes":{}}

# 0x68ace9 big context back to the item lookup
seq,back=aligned(0x68ace9,before=48,after=6)
result["item_source"]["0x68ace9"]={"resync_back":back,"insns":seq}
print("=== 0x68ace9: %d insns back=%s ==="%(len(seq),back))
for x in seq:
    if any(s in x["asm"] for s in ["a8022c","a83d4c","call","mov eax","mov ecx","mov edx","mov esi"]):
        print("  ",x["va"],x["bytes"],x["asm"],x["ops"])

# offset math
result["offset"]={"object_va":"0xa83d10","field_va":"0xa83d4c","delta":0xa83d4c-0xa83d10}
print("=== offset 0xa83d4c - 0xa83d10 =",hex(0xa83d4c-0xa83d10),"===")

# sha of 64-byte windows around each site
for va in [0x52d9de,0x685231,0x688109,0x68ace9]:
    off=va2off(va)
    result["window_hashes"]["0x%x"%va]={
        "window_32":sha(raw[off-16:off+16]),
        "window_64":sha(raw[off-32:off+32]),
        "bytes_at_site_16":raw[off:off+16].hex(),
    }
    print("WHASH 0x%x"%va,result["window_hashes"]["0x%x"%va]["window_32"][:24],
          result["window_hashes"]["0x%x"%va]["bytes_at_site_16"])

# exhaustive: any instruction whose detail op is mem with disp==0xa83d4c or base-less,
# scanning only windows around the 4 known write hits (no whole-.text detail)
# Plus: verify no 5-byte a3/89 pattern with 4c3da800 outside these 4 in whole .text
addr=b"\x4c\x3d\xa8\x00"
patterns={"a3":b"\xa3"+addr,"89_1d":b"\x89\x1d"+addr,"89_2d":b"\x89\x2d"+addr,
          "89_05":b"\x89\x05"+addr,"c7_05":b"\xc7\x05"+addr}
agg={}
for n,p in patterns.items():
    hs=[];q=0
    while True:
        k=TB.find(p,q)
        if k<0:break
        hs.append("0x%x"%(TVA+k));q=k+1
    agg[n]={"count":len(hs),"vas":hs}
print("=== exhaustive direct-write patterns ===")
for n,v in agg.items():print("  ",n,v["count"],v["vas"])
result["exhaustive_writes"]=agg

# check: do any 0xa8022c item-table loads feed eax near 0x68ace9?
hits=[x for x in seq if "a8022c" in x["asm"]]
print("=== [0xa8022c] hits near 0x68ace9 ===" ,len(hits))
for x in hits: print("  ",x["va"],x["bytes"],x["asm"])

with open(os.path.join(OUT,"source_evidence.json"),"w") as f:json.dump(result,f,indent=2,ensure_ascii=False)
print("WROTE source_evidence.json")
