#!/usr/bin/env python3
# R262 m8: 42 个被吞入口的失步跨度 + 真实解码 vs 扫描解码的模式对账 + 入口归属
import json,re,hashlib,pefile,bisect
from array import array
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n):
    o=T.PointerToRawData+(va-TB); return BUF[o:o+n]
def u32(va):
    o=None
    for s in pe.sections:
        b=s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase
        if b<=va<b+s.Misc_VirtualSize:
            d=va-b
            if d<s.SizeOfRawData: o=s.PointerToRawData+d
    return None if o is None else __import__('struct').unpack('<I',BUF[o:o+4])[0]
md=Cs(CS_ARCH_X86,CS_MODE_32)
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
S={}; L={}; B4={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: S[a]=len(p[0].split()); L[a]=p[1].strip(); B4[a]=p[0]
starts=sorted(S); sar=array('I',starts); bm=dict(zip(starts,[S[a] for a in starts]))
def present(a):
    i=bisect.bisect_left(sar,a); return i<len(starts) and starts[i]==a
mm=json.load(open(BASE+"/_r262_r17/m7_desync_strict.json"))
miss=[int(x,16) for x in mm["missed"]]
VT=set(r['V'] for r in json.load(open(BASE+"/_r255_r17/m7.json")))
def pats(seq):
    out=[]
    for a,n,mn,ops in seq:
        b=raw(a,n)
        if b[:2]==b"\xc7\x05": out.append(("c705_abs",hex(a),b.hex()))
        if b[:2] in (b"\xc7\x06",b"\xc7\x46",b"\xc7\x86"): out.append(("vptr_store",hex(a),b.hex()))
        if b[0]==0xff and 0x50<=b[1]<=0x57: out.append(("vcall_disp8",hex(a),b.hex()))
        if b[:2]==b"\xff\x12": out.append(("vcall_disp0",hex(a),b.hex()))
    return out
rows=[]
for G in miss:
    real=[]; resync=None
    for ins in md.disasm(raw(G,96),G):
        real.append((ins.address,ins.size,ins.mnemonic,ins.op_str))
        if ins.address>G and present(ins.address): resync=ins.address; break
    sweep=[]; a=G
    # 扫描在 [G,resync) 内的指令（可能从 G 之前的宿主指令开始，故取宿主起点到 resync）
    hs=starts[bisect.bisect_right(starts,G)-1]
    a=hs
    while a<=(resync or G):
        if a in bm:
            sweep.append((a,bm[a],L[a][:40],B4[a])); nxt=a+bm[a]
        else:
            nxt=a+1
        a=nxt if nxt>a else a+1
        if len(sweep)>40: break
    rows.append({"G":hex(G),"host":hex(hs),"off":G-hs,"resync":hex(resync) if resync else None,
                 "span":(resync-hs) if resync else None,
                 "real_pats":pats(real),"sweep_pats":pats(sweep),
                 "real_head":[[hex(a),n,mn,ops[:30]] for a,n,mn,ops in real[:3]]})
spans=[r["span"] for r in rows if r["span"]]
# 入口归属
gold=set()
for a in range(0x812004,0x815da0,4): gold.add(u32(a))
for a in range(0x815dac,0x815dbc,4): gold.add(u32(a))
atexit=set(int(x,16) for x in [])
M=json.load(open(BASE+"/_r261_r17/m22_construction_final.json"))
owners=set(int(e['owner'],16) for v in M['events'].values() for e in v)
in_gold=sum(1 for G in miss if G in gold)
in_own=sum(1 for G in miss if G in owners)
print("missed",len(miss),"spans",len(spans),"span_sum",sum(spans),
      "min/med/max",min(spans),sorted(spans)[len(spans)//2],max(spans))
print("in_startup_table",in_gold,[hex(G) for G in miss if G in gold])
print("in_ctor_event_owners",in_own)
nreal=sum(len(r["real_pats"]) for r in rows); nsw=sum(len(r["sweep_pats"]) for r in rows)
print("real_patterns",nreal,"sweep_patterns",nsw)
for r in rows:
    if r["real_pats"] or r["sweep_pats"] or r["resync"] is None:
        print(r["G"],"span",r["span"],"real",r["real_pats"],"sweep",r["sweep_pats"])
# 反控：随机 42 个真实起点，用同样方法算 span，比较分布
import random; random.seed(20261130)
cand=[a for a in starts if 0x402000<a<0x7d0000]
print(json.dumps({"selftest":{"exe_sha256":SHA,"missed":len(miss),"spans":len(spans),
      "span_sum":sum(spans),"span_min":min(spans),"span_max":max(spans),
      "in_startup_table":in_gold,"in_ctor_owners":in_own,
      "real_pats":nreal,"sweep_pats":nsw,
      "pos_0x42ff80":[r for r in rows if r["G"]=="0x42ff80"],
      "pos_0x4cb990":[r for r in rows if r["G"]=="0x4cb990"],
      "pos_0x723e40":[r for r in rows if r["G"]=="0x723e40"],
      "uncovered_regions":mm["selftest"]["uncovered_regions"],
      "uncovered_bytes":mm["selftest"]["uncovered_bytes"]}},ensure_ascii=False,indent=1)[:2600])
json.dump({"selftest":{"exe_sha256":SHA,"missed":len(miss),"spans":len(spans),
      "span_sum":sum(spans),"in_startup_table":in_gold,"in_ctor_owners":in_own,
      "real_pats":nreal,"sweep_pats":nsw},"rows":rows},
      open(BASE+"/_r262_r17/m8_span_patterns.json","w"),indent=1)
