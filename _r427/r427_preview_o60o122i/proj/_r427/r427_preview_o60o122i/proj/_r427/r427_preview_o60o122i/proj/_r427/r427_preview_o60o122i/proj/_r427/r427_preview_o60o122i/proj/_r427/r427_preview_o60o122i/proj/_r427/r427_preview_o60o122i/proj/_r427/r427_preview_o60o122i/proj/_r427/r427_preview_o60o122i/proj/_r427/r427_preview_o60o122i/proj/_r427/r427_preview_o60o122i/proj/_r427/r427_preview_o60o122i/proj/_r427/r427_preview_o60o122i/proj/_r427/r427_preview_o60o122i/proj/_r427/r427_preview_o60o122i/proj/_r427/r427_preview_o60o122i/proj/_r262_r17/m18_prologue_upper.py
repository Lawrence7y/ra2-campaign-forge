#!/usr/bin/env python3
# R262 m18: 失步上界——在被扫描吞掉的字节位置（非扫描起点）出现 MSVC 常见函数序言字节模式的次数
import json,re,hashlib,pefile,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
TEXT=BUF[T.PointerToRawData:T.PointerToRawData+T.Misc_VirtualSize]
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
sar=array('I',starts)
def is_start(a):
    i=bisect.bisect_left(sar,a); return i<len(starts) and starts[i]==a
PRO=[("push ebp;mov ebp,esp",b"\x55\x8b\xec"),
     ("push ebp;mov ebp,esp(mov edi,edi)",b"\x8b\xff\x55\x8b\xec"),
     ("push -1;push imm",b"\x6a\xff\x68"),
     ("xor eax,eax;mov ds:",b"\x33\xc0\xa3"),
     ("push esi;mov esi,ecx",b"\x56\x8b\xf1"),
     ("push ebx(53)+sub esp",b"\x53\x83\xec"),
     ("mov edi,edi;push esi",b"\x8b\xff\x56")]
res={}
tot_miss_pos=0
for name,pat in PRO:
    cnt=0; at_start=0; inside=0; samples=[]
    i=TEXT.find(pat)
    while i>=0:
        va=TB+i; cnt+=1
        if is_start(va): at_start+=1
        else:
            inside+=1
            if len(samples)<6: samples.append(hex(va))
        i=TEXT.find(pat,i+1)
    res[name]={"total":cnt,"at_start":at_start,"not_at_start":inside,"samples":samples}
    tot_miss_pos+=inside
print(json.dumps(res,indent=1))
# 正控：0x42ff80 处是 33 c0 a3 且它 not at start（失步点）
c33=[x for x in res["xor eax,eax;mov ds:"] ["samples"]]
print("pos ctrl 0x42ff80 in samples:", "0x42ff80" in c33)
# 反控：扫描起点覆盖 99.999% 字节，若模式与失步无关，则 not_at_start 的比例应 ≈ 随机字节比例；
# 用随机 4 字节模式（控制）计算同一比例作为基线
import random; random.seed(20261130)
base=[]
for _ in range(30):
    pat=bytes(random.randrange(256) for _ in range(3))
    i=TEXT.find(pat); c=0; s=0
    while i>=0 and c<4000:
        c+=1
        if is_start(TB+i): s+=1
        i=TEXT.find(pat,i+1)
    if c: base.append(1.0-s/c)
print("random 3-byte patterns not_at_start fractions", [round(x,4) for x in base])
sel={"exe_sha256":SHA,"insn":len(starts),"continuation_lines":CONT,
     "patterns":{k:{kk:vv for kk,vv in v.items() if kk!="samples"} for k,v in res.items()},
     "not_at_start_total":tot_miss_pos,
     "random_baseline_not_at_start":round(sum(base)/len(base),4) if base else None,
     "pos_42ff80_in_samples":"0x42ff80" in c33}
json.dump({"selftest":sel,"detail":res},open(BASE+"/_r262_r17/m18_prologue_upper.json","w"),indent=1)
