#!/usr/bin/env python3
# R262 m3: 修正 objdump 文本解析（长指令字节续行归并），重算 .text 覆盖缺口与启动表项存活率
import re,json,hashlib,pefile,struct
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
TEXT_LO,TEXT_HI=0x401000,0x7e038d
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; spans={}; CONT=0; CUR=None
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); rest=m.group(2).split("\t")
    if len(rest)>=2:                       # addr : bytes TAB mnemonic
        bs=rest[0].split(); txt=rest[1].strip()
        INS[a]=txt; spans[a]=[a,a+len(bs)]; CUR=a
    elif len(rest)==1 and rest[0].strip() and CUR is not None:
        # 纯字节续行：把字节数并入上一条指令长度
        n=len(rest[0].split()); spans[CUR][1]+=n; CONT+=1
addrs=sorted(INS)
# 覆盖缺口：按修正后的字节跨度
gaps=[]; cur=TEXT_LO
for a in addrs:
    lo,hi=spans[a]
    if lo<cur: cur=max(cur,hi); continue
    if lo>cur: gaps.append((cur,lo))
    cur=max(cur,hi)
if cur<TEXT_HI: gaps.append((cur,TEXT_HI))
gb=sum(b-a for a,b in gaps)
sel={}
sel["exe_sha256"]=SHA; sel["insn_count"]=len(INS); sel["continuation_lines"]=CONT
sel["0x40142f_span_is_8"] = spans.get(0x40142f,[0,0])[1]-0x40142f==8
sel["0x401436_not_insn"] = 0x401436 not in INS
sel["text_bytes"]=TEXT_HI-TEXT_LO; sel["gap_bytes"]=gb
sel["4cb990_text"]=INS.get(0x4cb990)
print(json.dumps(sel,indent=1,ensure_ascii=False))
print("n_gaps",len(gaps),"gap_bytes",gb,"covered",TEXT_HI-TEXT_LO-gb)
for a,b in gaps[:20]: print("  gap %08x..%08x len=%d"%(a,b,b-a))
json.dump({"selftest":sel,"gaps":[[hex(a),hex(b),b-a] for a,b in gaps]},
          open(BASE+"/_r262_r17/m3_parse_fix.json","w"),indent=1)
