#!/usr/bin/env python3
# R262 m6: 失步区间 = [被吞入口的宿主指令起点, 重新对齐点)，并与 R256-R261 全部证据站点求交
import json,re,hashlib,pefile
from array import array
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import bisect
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n):
    o=T.PointerToRawData+(va-TB); return BUF[o:o+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
S={}; L={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: S[a]=len(p[0].split()); L[a]=p[1].strip()
starts=sorted(S); sar=array('I',starts)
def hit(a):
    i=bisect.bisect_left(sar,a); return i<len(starts) and starts[i]==a
D=json.load(open(BASE+"/_r262_r17/m4_desync.json"))
miss=[int(x,16) for x in D["missed_targets"]]
spans=[]; fail=[]
for G in miss:
    i=bisect.bisect_right(starts,G)-1
    hs=starts[i]                    # 宿主指令起点（线性扫描把 G 吞进这条指令）
    # 从 G 入口对齐反汇编，找到第一个也在扫描起点集里的地址 → 重新对齐点
    resync=None; seq=[]
    try:
        for ins in md.disasm(raw(G,96),G):
            seq.append((ins.address,ins.size,ins.mnemonic,ins.op_str))
            if ins.address>G and hit(ins.address): resync=ins.address; break
    except Exception as e:
        fail.append((hex(G),str(e)))
    spans.append({'G':hex(G),'host_insn':hex(hs),'host_text':L[hs][:40],
                  'offset':G-hs,'resync':hex(resync) if resync else None,
                  'seq_head':[[hex(a),n,mn,ops[:40]] for a,n,mn,ops in seq[:3]]})
ok=[s for s in spans if s['resync']]
print('missed targets',len(miss),'with resync',len(ok),'no resync',len(spans)-len(ok),'errors',len(fail))
lens=[int(s['resync'],16)-int(s['host_insn'],16) for s in ok]
print('span len min/med/max',min(lens),sorted(lens)[len(lens)//2],max(lens),'sum',sum(lens))
print('span len hist',{k:lens.count(k) for k in sorted(set(lens))})
# 证据站点求交
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
w=[x['addr'] for s in A['slots'] for x in s['writes']]
B=json.load(open(BASE+"/_r260_r17/exec/B_absread.json"))
vs=[int(x[1],16) for x in B['virtual_via_slot']['strict_sites_detail']]
M=json.load(open(BASE+"/_r261_r17/m22_construction_final.json"))
ev=[int(e['site'],16) for k,v in M['events'].items() for e in v]
def inside(a):
    for s in ok:
        lo=int(s['host_insn'],16); hi=int(s['resync'],16)
        if lo<=a<hi: return s['G']
    return None
res={'abs_writes':len(w),'abs_writes_in_span':sum(1 for a in w if inside(a)),
     'strict_sites':len(vs),'strict_sites_in_span':sum(1 for a in vs if inside(a)),
     'ctor_events':len(ev),'ctor_events_in_span':sum(1 for a in ev if inside(a))}
print(json.dumps(res,indent=1))
sel={'exe_sha256':SHA,'missed':len(miss),'resynced':len(ok),
     'span_bytes_sum':sum(lens),'span_len_min':min(lens),'span_len_max':max(lens),
     'pos_42ff80':[s for s in spans if s['G']=='0x42ff80'],
     'pos_4cb990':[s for s in spans if s['G']=='0x4cb990'],
     'pos_723e40':[s for s in spans if s['G']=='0x723e40']}
print(json.dumps(sel,indent=1)[:1200])
json.dump({'selftest':sel,'spans':spans,'evidence_intersect':res},
          open(BASE+"/_r262_r17/m6_desync_spans.json","w"),indent=1)
