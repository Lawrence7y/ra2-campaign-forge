#!/usr/bin/env python3
# R262 m20: 52 个失步候选（并集）与 R256-R261 全部证据站点的交集，及每条证据线的字节级复核
import json,re,hashlib,pefile,bisect,struct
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
U=json.load(open(BASE+"/_r262_r17/m19_desync_union.json"))
cands=sorted(set(int(x,16) for x in U["prologue_only"])|set(int(x,16) for x in U["no_resync"]))
D=json.load(open(BASE+"/_r262_r17/m7_desync_strict.json"))
cands=sorted(set(cands)|set(int(x,16) for x in D["missed"]))
# 每个候选的失步跨度（[宿主起点, resync)）
spans=[]
for G in cands:
    hs=starts[bisect.bisect_right(starts,G)-1]
    r=None
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
    for ins in md.disasm(TEXT[G-TB:G-TB+64],G):
        if ins.address>G and is_start(ins.address): r=ins.address; break
    spans.append((hs, r if r else hs+bm[hs], G))
print("candidates",len(cands),"spans",len(spans),"span bytes",sum(hi-lo for lo,hi,G in spans))
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
W=[x['addr'] for s in A['slots'] for x in s['writes']]
B=json.load(open(BASE+"/_r260_r17/exec/B_absread.json"))
VS=[int(x[1],16) for x in B['virtual_via_slot']['strict_sites_detail']]
C=json.load(open(BASE+"/_r261_r17/m22_construction_final.json"))
EV=[int(e['site'],16) for v in C['events'].values() for e in v]
T0=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
def inany(a):
    return [hex(G) for lo,hi,G in spans if lo<=a<hi]
res={"abs_writes":{"total":len(W),"in_span":[ (hex(a),inany(a)) for a in W if inany(a)]},
     "strict_sites":{"total":len(VS),"in_span":[ (hex(a),inany(a)) for a in VS if inany(a)]},
     "ctor_events":{"total":len(EV),"in_span":[ (hex(a),inany(a)) for a in EV if inany(a)]}}
print(json.dumps({k:{"total":v["total"],"n_in_span":len(v["in_span"]),"sample":v["in_span"][:4]} for k,v in res.items()},indent=1))
# 字节级复核：341 写点处 6 字节必须等于已知写形（防失步漏识别）
bad=0
for a in W:
    b=INS.get(a)
    if b is None: bad+=1; continue
    bb=b[0]
    if not (bb[0]==0xC7 and bb[1]==0x05): bad+=1
print("abs write sites not decoded as c7 05:",bad)
sel={"exe_sha256":SHA,"candidates":len(cands),"span_bytes":sum(hi-lo for lo,hi,G in spans),
     "abs_in":len(res["abs_writes"]["in_span"]),"vs_in":len(res["strict_sites"]["in_span"]),
     "ev_in":len(res["ctor_events"]["in_span"]),"abs_bad_decode":bad,
     "cands": [hex(x) for x in cands]}
print(json.dumps({k:v for k,v in sel.items() if k!='cands'},indent=1))
json.dump({"selftest":sel,"spans":[[hex(lo),hex(hi),hex(G)] for lo,hi,G in spans]},
          open(BASE+"/_r262_r17/m20_evidence_intersect.json","w"),indent=1)
