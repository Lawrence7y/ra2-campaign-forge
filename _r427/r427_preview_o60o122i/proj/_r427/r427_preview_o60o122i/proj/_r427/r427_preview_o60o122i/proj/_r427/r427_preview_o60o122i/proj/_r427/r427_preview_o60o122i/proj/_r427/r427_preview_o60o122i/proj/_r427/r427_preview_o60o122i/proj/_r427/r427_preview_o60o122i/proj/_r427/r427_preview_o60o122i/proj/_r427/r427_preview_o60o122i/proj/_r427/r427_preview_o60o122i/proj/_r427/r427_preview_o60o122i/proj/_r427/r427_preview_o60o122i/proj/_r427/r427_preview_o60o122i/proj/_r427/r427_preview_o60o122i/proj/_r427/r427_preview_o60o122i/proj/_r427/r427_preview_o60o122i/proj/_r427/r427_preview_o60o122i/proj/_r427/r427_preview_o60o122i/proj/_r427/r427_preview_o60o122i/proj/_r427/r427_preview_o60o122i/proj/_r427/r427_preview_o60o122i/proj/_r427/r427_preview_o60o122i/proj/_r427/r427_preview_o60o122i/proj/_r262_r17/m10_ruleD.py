#!/usr/bin/env python3
# R262 m10: 规则 D 复算——配对律的 k 位 distinct 数推导 + 模式检测器正控 + 与失步跨度的求交
import json,re,hashlib,pefile,struct,bisect
from array import array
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
    return None if o is None else struct.unpack('<I',BUF[o:o+4])[0]
m7=json.load(open(BASE+"/_r255_r17/m7.json"))
def nm(r): return r['bcdnames'][0] if r['bcdnames'] else ''
def arg(n):
    m=re.match(r'\.\?AV\?\$(?:Dynamic)?VectorClass@(.*)@@$',n); return m.group(1) if m else None
t7=[r for r in m7 if r['slots']==7]
vec=[r for r in t7 if nm(r).startswith('.?AV?$VectorClass@')]
dyn=[r for r in t7 if nm(r).startswith('.?AV?$DynamicVectorClass@')]
oth=[r for r in t7 if r not in vec and r not in dyn]
print('7slot',len(t7),'vec',len(vec),'dyn',len(dyn),'other',len(oth))
def kdist(rows):
    out={}
    for k in range(7):
        s=set()
        for r in rows:
            v=u32(r['V']+4*k)
            if v is not None: s.add(v)
        out[k]=len(s)
    return out
print('k distinct over 412',kdist(t7))
print('k distinct over 395 (vec+dyn)',kdist(vec+dyn))
print('k distinct over 200 vec',kdist(vec))
print('k distinct over 195 dyn',kdist(dyn))
# 推导检验：配对律 ⇒ 395 表里 k in {1,6} 的 distinct = 195 + 5孤儿 = 200
vm={arg(nm(r)):r for r in vec}; dm={arg(nm(r)):r for r in dyn}
common=set(vm)&set(dm); orphan=[a for a in vm if a not in dm]
print('common',len(common),'orphan vec',len(orphan),sorted(orphan))
k1=set(); k6=set()
for a in common:
    k1.add(u32(vm[a]['V']+4)); k6.add(u32(vm[a]['V']+24))
for a in orphan:
    k1.add(u32(vm[a]['V']+4)); k6.add(u32(vm[a]['V']+24))
print('derived k1 distinct',len(k1),'k6 distinct',len(k6))
print('shared k1 values count',len(set(u32(vm[a]['V']+4) for a in common)))
# 模式检测器正控
def pats(seq):
    out=[]
    for a,n in seq:
        b=raw(a,n)
        if b[:2]==b"\xc7\x05": out.append("c705")
        if b[:2] in (b"\xc7\x06",b"\xc7\x46",b"\xc7\x86"): out.append("vptr")
        if b[0]==0xff and 0x50<=b[1]<=0x57: out.append("vcall8")
        if b[:2]==b"\xff\x12": out.append("vcall0")
    return out
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
S={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: S[a]=len(p[0].split())
def win(lo,hi):
    out=[];a=lo
    while a<hi:
        n=S.get(a,1); out.append((a,n)); a+=n
    return out
print('pos ctrl 0x40b563..0x40b58c pats',pats(win(0x40b563,0x40b58c)))
print('pos ctrl 0x4109f3..0x410a00 pats',pats(win(0x4109f3,0x410a00)))
# 与失步跨度求交（用 m8 的 span 定义）
M8=json.load(open(BASE+"/_r262_r17/m8_span_patterns.json"))
spans=[(int(r['host'],16),int(r['resync'],16)) for r in M8['rows'] if r['resync']]
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
W=[x['addr'] for s in A['slots'] for x in s['writes']]
B=json.load(open(BASE+"/_r260_r17/exec/B_absread.json"))
VS=[int(x[1],16) for x in B['virtual_via_slot']['strict_sites_detail']]
C=json.load(open(BASE+"/_r261_r17/m22_construction_final.json"))
EV=[int(e['site'],16) for v in C['events'].values() for e in v]
def inany(a):
    return any(lo<=a<hi for lo,hi in spans)
print('spans',len(spans),'span_bytes',sum(hi-lo for lo,hi in spans))
print('abs_writes_in',sum(inany(a) for a in W),'of',len(W))
print('strict_sites_in',sum(inany(a) for a in VS),'of',len(VS))
print('ctor_events_in',sum(inany(a) for a in EV),'of',len(EV))
json.dump({"selftest":{"exe_sha256":SHA,"t7":len(t7),"vec":len(vec),"dyn":len(dyn),"other":len(oth),
    "k_dist_412":kdist(t7),"k_dist_395":kdist(vec+dyn),"derived_k1":len(k1),"derived_k6":len(k6),
    "common_pairs":len(common),"orphans":sorted(orphan),
    "pos_40b563":pats(win(0x40b563,0x40b58c)),"pos_4109f3":pats(win(0x4109f3,0x410a00)),
    "span_count":len(spans),"span_bytes":sum(hi-lo for lo,hi in spans),
    "abs_in":sum(inany(a) for a in W),"abs_total":len(W),
    "vs_in":sum(inany(a) for a in VS),"vs_total":len(VS),
    "ev_in":sum(inany(a) for a in EV),"ev_total":len(EV)}},
    open(BASE+"/_r262_r17/m10_ruleD.json","w"),indent=1)
