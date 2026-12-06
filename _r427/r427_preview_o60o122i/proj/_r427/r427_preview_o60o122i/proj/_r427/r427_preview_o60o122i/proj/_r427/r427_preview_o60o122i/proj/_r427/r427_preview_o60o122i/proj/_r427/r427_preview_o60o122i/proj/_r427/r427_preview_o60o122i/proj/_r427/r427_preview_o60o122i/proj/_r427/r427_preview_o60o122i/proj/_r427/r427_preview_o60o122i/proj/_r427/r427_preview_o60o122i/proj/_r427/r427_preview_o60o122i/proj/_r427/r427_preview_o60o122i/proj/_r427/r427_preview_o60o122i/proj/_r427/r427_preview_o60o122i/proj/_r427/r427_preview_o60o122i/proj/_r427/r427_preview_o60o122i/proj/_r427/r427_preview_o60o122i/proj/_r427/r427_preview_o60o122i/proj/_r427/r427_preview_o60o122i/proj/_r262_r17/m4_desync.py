#!/usr/bin/env python3
# R262 m4: 主会话独立实现——从 call/jmp 直接目标反推 objdump 线性扫描的失步区间
import re,json,hashlib,pefile,struct,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
TEXT_LO,TEXT_HI=0x401000,0x7e038d
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
start=array('I'); blen=array('H'); tgt=array('I')
CUR=-1; CONT=0; NOTGT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); parts=m.group(2).split("\t")
    if len(parts)>=2:
        bs=parts[0].split(); txt=parts[1].strip()
        start.append(a); blen.append(len(bs)); CUR=len(start)-1
        if txt.startswith("call") or txt.startswith("jmp"):
            mm=re.search(r"0x([0-9a-f]+)",txt)
            if mm:
                v=int(mm.group(1),16)
                if TEXT_LO<=v<TEXT_HI: tgt.append(v)
    elif len(parts)==1 and parts[0].strip() and CUR>=0:
        blen[CUR]+=len(parts[0].split()); CONT+=1
starts=sorted(start); bmap={a:b for a,b in zip(start,blen)}
def present(a): 
    i=bisect.bisect_left(starts,a); return i<len(starts) and starts[i]==a
# gaps
gaps=[]; cur=TEXT_LO
for a in starts:
    hi=a+bmap[a]
    if a<cur: cur=max(cur,hi); continue
    if a>cur: gaps.append((cur,a))
    cur=max(cur,hi)
if cur<TEXT_HI: gaps.append((cur,TEXT_HI))
T=sorted(set(tgt))
miss=[t for t in T if not present(t)]
# cluster missed targets
regs=[]
for t in miss:
    if regs and t-regs[-1][1]<=8: regs[-1][1]=t; regs[-1][2]+=1
    else: regs.append([t,t,1])
sel={}
sel["exe_sha256"]=SHA
sel["insn_count"]=len(starts); sel["continuation_lines"]=CONT
sel["targets_total"]=len(tgt); sel["targets_distinct"]=len(T)
sel["targets_missing"]=len(miss)
sel["pct_missing"]=round(100.0*len(miss)/len(T),3)
sel["regions"]=len(regs)
sel["gap_bytes"]=sum(b-a for a,b in gaps)
sel["first_start_ok"]=starts[0]==0x401000
sel["0x40b540_present"]=present(0x40b540)
sel["0x42ff80_present"]=present(0x42ff80); sel["0x42ff81_present"]=present(0x42ff81)
sel["0x4cb990_present"]=present(0x4cb990); sel["0x723e40_present"]=present(0x723e40)
# 负控：8 字节对齐伪入口随机 200 个，落在 starts 内的比例
import random
random.seed(20261130)
pseudo=[TEXT_LO+8*random.randrange((TEXT_HI-TEXT_LO)//8) for _ in range(200)]
sel["negctrl_pseudo_entry_hit"]=sum(1 for p in pseudo if present(p))
print(json.dumps(sel,indent=1,ensure_ascii=False))
print("regions:")
for lo,hi,c in regs: print("  %08x..%08x killed=%d span=%d"%(lo,hi,c,hi-lo))
print("gaps:",[(hex(a),hex(b),b-a) for a,b in gaps])
json.dump({"selftest":sel,"regions":[[hex(a),hex(b),c] for a,b,c in regs],
           "missed_targets":[hex(t) for t in miss],
           "gaps":[[hex(a),hex(b),b-a] for a,b in gaps]},
          open(BASE+"/_r262_r17/m4_desync.json","w"),indent=1)
