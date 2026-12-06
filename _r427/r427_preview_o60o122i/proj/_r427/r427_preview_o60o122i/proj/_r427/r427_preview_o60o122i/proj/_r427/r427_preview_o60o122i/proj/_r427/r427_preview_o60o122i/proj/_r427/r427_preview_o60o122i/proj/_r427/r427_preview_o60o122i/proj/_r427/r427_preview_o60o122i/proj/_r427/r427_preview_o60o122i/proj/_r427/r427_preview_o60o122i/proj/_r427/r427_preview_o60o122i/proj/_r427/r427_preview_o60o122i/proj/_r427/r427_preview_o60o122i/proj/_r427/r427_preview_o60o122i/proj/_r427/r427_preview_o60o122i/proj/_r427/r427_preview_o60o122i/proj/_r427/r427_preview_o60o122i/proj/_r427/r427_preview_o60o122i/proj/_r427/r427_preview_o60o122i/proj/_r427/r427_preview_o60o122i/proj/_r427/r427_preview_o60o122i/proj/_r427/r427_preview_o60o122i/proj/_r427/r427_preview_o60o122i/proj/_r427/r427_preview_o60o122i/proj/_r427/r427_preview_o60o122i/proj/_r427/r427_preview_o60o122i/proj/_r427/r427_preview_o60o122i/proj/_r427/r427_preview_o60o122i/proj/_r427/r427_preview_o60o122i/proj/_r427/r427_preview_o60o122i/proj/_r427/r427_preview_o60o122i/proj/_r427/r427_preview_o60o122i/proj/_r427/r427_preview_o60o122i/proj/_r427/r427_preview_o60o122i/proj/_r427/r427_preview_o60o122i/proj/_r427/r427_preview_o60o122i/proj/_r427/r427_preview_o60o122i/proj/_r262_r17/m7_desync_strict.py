#!/usr/bin/env python3
# R262 m7: 严格口径（只取直接 call/jmp，排除 call/jmp DWORD PTR ds:/[reg+disp]）重算失步区间，与执行卡 A 对账
import json,re,hashlib,pefile,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
TEXT_LO,TEXT_HI=0x401000,0x7e038d
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
DIRECT=re.compile(r"^(call|jmp)\s+0x([0-9a-f]+)$")
starts=array('I'); lens=array('H'); direct_miss=[]; all_tgt=0; indirect=0
CUR=-1; CONT=0
rows=[]
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2:
        bs=p[0].split(); txt=p[1].strip()
        starts.append(a); lens.append(len(bs)); CUR=len(starts)-1
        if txt.startswith(("call","jmp")):
            d=DIRECT.match(txt)
            if d:
                v=int(d.group(2),16)
                if TEXT_LO<=v<TEXT_HI: rows.append(v); all_tgt+=1
            else: indirect+=1
    elif len(p)==1 and p[0].strip() and CUR>=0:
        lens[CUR]+=len(p[0].split()); CONT+=1
S=sorted(starts); sar=array('I',S)
def present(a):
    i=bisect.bisect_left(sar,a); return i<len(S) and S[i]==a
U=sorted(set(rows)); miss=[t for t in U if not present(t)]
gaps=[]; cur=TEXT_LO; bm=dict(zip(starts,lens))
for a in S:
    hi=a+bm[a]
    if a<cur: cur=max(cur,hi); continue
    if a>cur: gaps.append((cur,a))
    cur=max(cur,hi)
if cur<TEXT_HI: gaps.append((cur,TEXT_HI))
regs=[]
for t in miss:
    if regs and t-regs[-1][1]<=8: regs[-1][1]=t; regs[-1][2]+=1
    else: regs.append([t,t,1])
out={"selftest":{"exe_sha256":SHA,"insn_count":len(S),"continuation_lines":CONT,
        "direct_target_refs":len(rows),"direct_targets_unique":len(U),
        "indirect_call_jmp_skipped":indirect,
        "missing_unique":len(miss),"missing_refs":sum(1 for r in rows if not present(r)),
        "pct_missing":round(100*len(miss)/len(U),4),
        "regions":len(regs),"region_span_bytes":sum(hi-lo for lo,hi,c in regs),
        "uncovered_bytes":sum(b-a for a,b in gaps),"uncovered_regions":len(gaps),
        "pos_0x42ff80_present":present(0x42ff80),"pos_0x4cb990_present":present(0x4cb990),
        "pos_0x723e40_present":present(0x723e40),"pos_0x40b540_present":present(0x40b540),
        "first_start":hex(S[0])},
     "regions":[[hex(a),hex(b),c] for a,b,c in regs],
     "gaps":[[hex(a),hex(b),b-a] for a,b in gaps],
     "missed":[hex(t) for t in miss]}
print(json.dumps(out["selftest"],indent=1))
print("regions:",out["regions"])
print("gaps:",out["gaps"])
json.dump(out,open(BASE+"/_r262_r17/m7_desync_strict.json","w"),indent=1)
