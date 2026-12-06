#!/usr/bin/env python3
# R262 m16: 第二种绝对存形 a3 (mov ds:<imm32>,eax) 的普查：是否写入 177 个静态槽 / 是否搬运虚表常量
import json,re,hashlib,pefile,struct,bisect
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None; CONT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]; CONT+=1
starts=sorted(INS); bm={a:len(INS[a][0]) for a in starts}
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
slots={s['target'] for s in A['slots']}
m7=json.load(open(BASE+"/_r255_r17/m7.json")); VT={r['V'] for r in m7}
a3=[a for a in starts if INS[a][0][:1]==[0xA3]]
print('a3 form count',len(a3),'continuation',CONT,'insn',len(starts))
tg=[struct.unpack('<I',bytes(INS[a][0][1:5]))[0] for a in a3]
from collections import Counter
print('a3 distinct targets',len(set(tg)))
print('a3 targets in 177 slots',len(set(tg)&slots),[hex(x) for x in sorted(set(tg)&slots)][:6])
print('a3 targets in .data range',sum(1 for t in set(tg) if 0x812000<=t<0xb79be4))
# 反控：随机 341 个 .data 4 对齐地址里落在 slots 的期望
import random; random.seed(20261130)
pool=[0x812000+4*i for i in range((0xb79be4-0x812000)//4)]
rnd=random.sample(pool,1000)
print('negctrl 1000 random .data addr in slots',sum(1 for x in rnd if x in slots))
# a3 站点里，eax 最近一条装入是否等于某张虚表 / 某槽
def near_eax(a,back=8):
    i=bisect.bisect_left(starts,a)
    out=[]
    j=i-1
    while j>=0 and len(out)<back:
        b=INS[starts[j]][0]; txt=INS[starts[j]][1]
        out.append((starts[j],txt))
        if txt.startswith(('call','ret','jmp')): break
        j-=1
    return out
cnt_vt=0; cnt_slot=0; ex=[]
for a in a3:
    prev=near_eax(a)
    hit=None
    for ad,txt in prev:
        m=re.match(r'mov\s+eax,(?:DWORD PTR ds:)?0x([0-9a-f]+)',txt)
        if m:
            v=int(m.group(1),16); hit=v; break
    if hit is not None:
        if hit in VT: cnt_vt+=1; ex.append((hex(a),hex(hit),'vt'))
        elif hit in slots: cnt_slot+=1; ex.append((hex(a),hex(hit),'slot'))
print('a3 with eax<-vt',cnt_vt,'eax<-slot',cnt_slot)
print('examples',ex[:8])
sel={"exe_sha256":SHA,"a3_count":len(a3),"a3_distinct_targets":len(set(tg)),
     "a3_in_slots":len(set(tg)&slots),"a3_in_data":sum(1 for t in set(tg) if 0x812000<=t<0xb79be4),
     "a3_eax_from_vt":cnt_vt,"a3_eax_from_slot":cnt_slot,
     "negctrl_slots_hits":sum(1 for x in rnd if x in slots)}
print(json.dumps(sel,indent=1))
json.dump({"selftest":sel,"examples":ex,
           "a3_targets_sample":[hex(t) for t in sorted(set(tg))[:20]]},
          open(BASE+"/_r262_r17/m16_a3form.json","w"),indent=1)
