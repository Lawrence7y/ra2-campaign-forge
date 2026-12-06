#!/usr/bin/env python3
# R262 m9: 失步成因分类——宿主指令是否起源于非代码（objdump 省略的数据区 / 明显垃圾字节 / int3 填充）
import json,re,hashlib,pefile,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n):
    o=T.PointerToRawData+(va-TB); return BUF[o:o+n]
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
S={}; L={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: S[a]=len(p[0].split()); L[a]=p[1].strip()
starts=sorted(S); sar=array('I',starts); bm=dict(zip(starts,[S[a] for a in starts]))
D=json.load(open(BASE+"/_r262_r17/m7_desync_strict.json"))
regs=[[int(a,16),int(b,16),c] for a,b,c in D["regions"]]
miss=[int(x,16) for x in D["missed"]]
def cls(hs):
    b=raw(hs,8)
    if b[0] in (0x00,0x01,0x02,0x03) and b.count(0)>3: return "data_zero_run"
    if b[:1]==b"\xcc": return "int3_pad"
    if b[:1]==b"\x90": return "nop_pad"
    # 宿主指令是否跨过了 >=2 个 int3/nop 填充字节
    inner=raw(hs,bm[hs])
    if inner.count(b"\x90")>=2 or inner.count(b"\xcc")>=2: return "insn_covers_pad"
    return "other"
rows=[]
for lo,hi,c in regs:
    for G in [m for m in miss if lo<=m<=hi]:
        hs=starts[bisect.bisect_right(starts,G)-1]
        rows.append({"G":hex(G),"host":hex(hs),"host_text":L[hs][:44],"host_len":bm[hs],
                     "off":G-hs,"cls":cls(hs),"host_bytes":raw(hs,bm[hs]).hex()})
from collections import Counter
cc=Counter(r["cls"] for r in rows)
print("rows",len(rows),"classes",cc)
for r in rows[:8]: print(r)
# 3 个启动表项单独归类
gold_extra=[0x42ff80,0x4cb990,0x723e40]
er=[]
for G in gold_extra:
    hs=starts[bisect.bisect_right(starts,G)-1]
    er.append({"G":hex(G),"host":hex(hs),"host_text":L[hs][:44],"cls":cls(hs),
               "host_bytes":raw(hs,bm[hs]).hex(),"real_head":raw(G,3).hex()})
print("startup-table swallowed:",er)
sel={"exe_sha256":SHA,"dir_rows":len(rows),"classes":dict(cc),
     "startup_swallowed":er,
     "pos_4cb78_ok": raw(0x4cb97c,4).hex()}
print(json.dumps(sel,ensure_ascii=False,indent=1))
json.dump({"selftest":sel,"rows":rows},open(BASE+"/_r262_r17/m9_desync_cause.json","w"),indent=1)
