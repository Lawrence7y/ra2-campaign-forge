#!/usr/bin/env python3
# R262 m19: 失步点集合的并集与基线——序言模式检出 vs 直接目标检出；随机字节基线用足够样本
import json,re,random,hashlib,pefile,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
TEXT=BUF[T.PointerToRawData:T.PointerToRawData+T.Misc_VirtualSize]
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]
starts=sorted(INS); sar=array('I',starts); bm={a:len(INS[a][0]) for a in starts}
def is_start(a):
    i=bisect.bisect_left(sar,a); return i<len(starts) and starts[i]==a
PRO=[b"\x55\x8b\xec",b"\x8b\xff\x55\x8b\xec",b"\x6a\xff\x68",b"\x33\xc0\xa3",b"\x56\x8b\xf1",b"\x8b\xff\x56"]
pro_hits=set()
for pat in PRO:
    i=TEXT.find(pat)
    while i>=0:
        va=TB+i
        if not is_start(va): pro_hits.add(va)
        i=TEXT.find(pat,i+1)
D=json.load(open(BASE+"/_r262_r17/m7_desync_strict.json"))
dir_miss=set(int(x,16) for x in D["missed"])
print("prologue-derived desync candidates",len(pro_hits),sorted(hex(x) for x in pro_hits))
print("direct-target-derived",len(dir_miss))
print("overlap",len(pro_hits&dir_miss),sorted(hex(x) for x in pro_hits&dir_miss))
print("prologue only",sorted(hex(x) for x in pro_hits-dir_miss))
print("direct only count",len(dir_miss-pro_hits))
union=pro_hits|dir_miss
print("union",len(union))
# 随机字节基线：2000 个随机 3 字节模式，统计命中总数与 not-start 命中数
random.seed(20261130)
tot=0; ns=0
for _ in range(2000):
    pat=bytes(random.randrange(256) for _ in range(3))
    i=TEXT.find(pat)
    while i>=0:
        tot+=1
        if not is_start(TB+i): ns+=1
        i=TEXT.find(pat,i+1)
print("random 3B baseline hits",tot,"not_at_start",ns,"fraction",round(ns/tot,4) if tot else None)
# 序言模式基线：同样 11 个模式的命中总数与 not-start
pro_tot=0
for pat in PRO:
    i=TEXT.find(pat)
    while i>=0: pro_tot+=1; i=TEXT.find(pat,i+1)
print("prologue patterns total hits",pro_tot,"not_at_start",len(pro_hits),"fraction",round(len(pro_hits)/pro_tot,4))
# 交叉验证：union 中每个点用 capstone 从该点解码，是否能 resync 回扫描起点
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def raw(va,n): return TEXT[va-TB:va-TB+n]
ok=0; bad=[]
for G in sorted(union):
    r=None
    for ins in md.disasm(raw(G,64),G):
        if ins.address>G and is_start(ins.address): r=ins.address; break
    if r: ok+=1
    else: bad.append(hex(G))
sel={"exe_sha256":SHA,"prologue_candidates":len(pro_hits),"direct_candidates":len(dir_miss),
     "overlap":len(pro_hits&dir_miss),"prologue_only":sorted(hex(x) for x in pro_hits-dir_miss),
     "union":len(union),"resynced":ok,"no_resync":bad,
     "random_baseline":{"hits":tot,"not_at_start":ns,"fraction":round(ns/tot,4) if tot else None},
     "prologue_baseline":{"hits":pro_tot,"not_at_start":len(pro_hits),
                          "fraction":round(len(pro_hits)/pro_tot,4)}}
print(json.dumps(sel,indent=1))
json.dump(sel,open(BASE+"/_r262_r17/m19_desync_union.json","w"),indent=1)
