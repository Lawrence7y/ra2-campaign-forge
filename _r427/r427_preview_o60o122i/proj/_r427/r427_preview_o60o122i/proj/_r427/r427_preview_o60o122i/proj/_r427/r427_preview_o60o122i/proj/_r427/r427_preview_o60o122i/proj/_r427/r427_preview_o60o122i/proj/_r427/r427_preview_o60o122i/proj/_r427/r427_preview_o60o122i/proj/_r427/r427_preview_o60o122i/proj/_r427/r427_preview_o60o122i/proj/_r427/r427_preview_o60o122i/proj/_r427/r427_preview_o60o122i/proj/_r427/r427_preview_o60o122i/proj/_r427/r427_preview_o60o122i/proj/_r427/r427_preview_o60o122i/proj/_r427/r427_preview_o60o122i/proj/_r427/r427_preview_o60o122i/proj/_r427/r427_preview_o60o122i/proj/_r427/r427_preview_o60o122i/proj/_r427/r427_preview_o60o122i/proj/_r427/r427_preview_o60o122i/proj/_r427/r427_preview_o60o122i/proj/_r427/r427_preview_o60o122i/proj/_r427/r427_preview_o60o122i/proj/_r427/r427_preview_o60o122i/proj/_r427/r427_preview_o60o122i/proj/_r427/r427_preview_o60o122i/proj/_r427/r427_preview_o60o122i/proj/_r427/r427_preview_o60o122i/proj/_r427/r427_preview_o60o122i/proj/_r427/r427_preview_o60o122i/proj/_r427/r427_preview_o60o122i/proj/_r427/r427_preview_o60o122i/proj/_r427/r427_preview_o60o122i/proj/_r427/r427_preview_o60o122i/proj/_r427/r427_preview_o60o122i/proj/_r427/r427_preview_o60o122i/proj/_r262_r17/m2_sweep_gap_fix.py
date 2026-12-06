#!/usr/bin/env python3
# R262 m2: 修正 m1 的解析缺陷（objdump 长指令的字节续行被当成独立指令），重算真实覆盖缺口
import re,json,hashlib,pefile,struct
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
TEXT_LO,TEXT_HI=0x401000,0x7e038d
pat=re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]*)\t(.*)$")
INS={}; CONT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=pat.match(line)
    if not m: continue
    a=int(m.group(1),16); bs=m.group(2).split(); txt=m.group(3).strip()
    if not txt:            # 字节续行，不是新指令
        CONT+=1; continue
    INS[a]=(len(bs),txt)
addrs=sorted(INS)
gaps=[]; cur=TEXT_LO
for a in addrs:
    if a<cur: continue
    if a>cur: gaps.append((cur,a))
    cur=a+INS[a][0]
if cur<TEXT_HI: gaps.append((cur,TEXT_HI))
sel={}
sel["exe_sha256"]=SHA
sel["continuation_lines_skipped"]=CONT
sel["insn_count"]=len(INS)
# 正控：长指令 test BYTE PTR [esp+0x190],0x10 的字节续行 0x401436 不得成为指令起点
sel["0x401436_not_insn"]=0x401436 not in INS
sel["0x40142f_is_test"]=INS.get(0x40142f,("",""))[1].startswith("test")
# 正控：0x4cb990 确实不在线性扫描结果里
sel["0x4cb990_in_sweep"]=0x4cb990 in INS
sel["bytes_4cb990"]=BUF[next(s.PointerToRawData+0x4cb990-(s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase) for s in pe.sections if s.Name.startswith(b".text")):][:4].hex()
sel["0x40b540_in_sweep"]=0x40b540 in INS
print(json.dumps(sel,indent=1,ensure_ascii=False))
print("n_gaps",len(gaps),"gap_bytes",sum(b-a for a,b in gaps),"text",TEXT_HI-TEXT_LO)
for a,b in gaps: print("  gap %08x..%08x len=%d"%(a,b,b-a))
# 启动表项命中率重算
def off(va):
    for s in pe.sections:
        base=s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase
        if base<=va<base+s.Misc_VirtualSize:
            d=va-base
            return s.PointerToRawData+d if d<s.SizeOfRawData else None
def u32(va):
    o=off(va); return None if o is None else struct.unpack("<I",BUF[o:o+4])[0]
gold=[u32(a) for a in range(0x812004,0x815da0,4)]+[u32(a) for a in range(0x815dac,0x815db8,4)]
gold=[g for g in gold if g]
miss=[g for g in gold if g not in INS]
print("gold",len(gold),"missing",len(miss),[hex(x) for x in miss])
json.dump({"selftest":sel,"n_gaps":len(gaps),"gaps":[[hex(a),hex(b),b-a] for a,b in gaps],
           "gold":len(gold),"gold_missing":[hex(x) for x in miss]},
          open(BASE+"/_r262_r17/m2_sweep_gap_fix.json","w"),indent=1)
