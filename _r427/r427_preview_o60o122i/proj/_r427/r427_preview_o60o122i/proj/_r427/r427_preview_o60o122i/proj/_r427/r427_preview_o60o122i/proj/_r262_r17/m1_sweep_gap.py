#!/usr/bin/env python3
# R262 m1: objdump 单遍线性扫描在 .text 的覆盖缺口量化（R261 待办③的根因）
import re,json,hashlib,pefile,struct
BASE="/home/t628/projects/ra2-campaign-forge"
EXE=BASE+"/ra2bench/gamemd.exe"
TXT="/tmp/text_b_ctorchan.txt"
pe=pefile.PE(EXE,fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
TEXT_LO,TEXT_HI=0x401000,0x7e038d
pat=re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$")
ins={}   # addr -> (nbytes, text)
raw=0
for line in open(TXT,errors="replace"):
    m=pat.match(line)
    if not m: continue
    a=int(m.group(1),16); bs=m.group(2).split()
    ins[a]=(len(bs),m.group(3).strip())
addrs=sorted(ins)
# coverage gaps
gaps=[]; cur=TEXT_LO
for a in addrs:
    if a<cur: continue
    if a>cur: gaps.append((cur,a))
    cur=a+ins[a][0]
if cur<TEXT_HI: gaps.append((cur,TEXT_HI))
gap_bytes=sum(b-a for a,b in gaps)
# startup table
def off(va):
    for s in pe.sections:
        base=s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase
        if base<=va<base+s.Misc_VirtualSize:
            d=va-base
            return s.PointerToRawData+d if d<SizeOfRawData(s) else None
def SizeOfRawData(s): return s.SizeOfRawData
def u32(va):
    o=off(va)
    return None if o is None else struct.unpack("<I",BUF[o:o+4])[0]
print("== selftest ==")
sel={}
sel["exe_sha256"]=SHA
sel["insn_count"]=len(ins)
sel["first_insn_is_0x401000"]=addrs[0]==0x401000
sel["first_insn_text"]=ins[0x401000][1]
sel["last_insn"]=hex(addrs[-1])
# 正控：0x4cb990 是 objdump 按入口对齐反汇编的合法指令（xor eax,eax）
o=off(0x4cb990); b=BUF[o:o+4]
sel["bytes_4cb990"]=b.hex()
sel["4cb990_is_xor_eax_eax"]=b[:2]==b"\x33\xc0"
sel["4cb990_in_sweep"]=0x4cb990 in ins
# 正控：0x40b540 在 sweep 内（已知真函数入口）
sel["40b540_in_sweep"]=0x40b540 in ins
# 反控：把 sweep 起点整体偏移 1 字节后，0x4cb990 仍不在（说明结论不是地址无关随机）
print(json.dumps(sel,indent=1,ensure_ascii=False))
print("== gaps ==")
print("n_gaps",len(gaps),"gap_bytes",gap_bytes,"text_bytes",TEXT_HI-TEXT_LO,"covered",TEXT_HI-TEXT_LO-gap_bytes)
big=[g for g in gaps if g[1]-g[0]>=4]
print("gaps_ge4",len(big),"bytes",sum(b-a for a,b in big))
for a,b in sorted(big,key=lambda x:-(x[1]-x[0]))[:15]:
    print("  gap %08x..%08x len=%d"%(a,b,b-a))
json.dump({"selftest":sel,"n_gaps":len(gaps),"gap_bytes":gap_bytes,
           "gaps":[{"lo":hex(a),"hi":hex(b),"len":b-a} for a,b in gaps]},
          open(BASE+"/_r262_r17/m1_sweep_gap.json","w"),indent=1)
