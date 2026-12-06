#!/usr/bin/env python3
# R262 m14: 失步点的上界估计——不依赖 call/jmp 引用，用「字节级可解码性自检」找出所有扫描起点处的
# 『扫描解码与入口对齐解码不一致』的地址族，给出真实失步点规模的另一种口径
import json,re,hashlib,pefile,bisect,random
from array import array
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
def raw(va,n):
    o=T.PointerToRawData+(va-TB); return BUF[o:o+n]
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None; CONT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]; CONT+=1
starts=sorted(INS); sar=array('I',starts); bm={a:len(INS[a][0]) for a in starts}
def present(a):
    i=bisect.bisect_left(sar,a); return i<len(starts) and starts[i]==a
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
# 判据：对每个扫描起点 S，若「从 S 入口对齐解码」的第一条指令与扫描给出的那条字节长度/文本不同，
# 则 S 是一个「可再同步点」。这类点给出的是失步的『潜在位置』上界（含大量正常情况：
# 从任意指令起点重新同步必然一致，故这类点应接近 0 —— 这就是本判据的阴性对照）。
# 真正的失步证据在反方向：扫描起点 S 的前一地址 S-1 开始解码若能与扫描不同 → 说明 S 处边界存疑。
def dec_at(a,lim=16):
    out=[]
    for ins in md.disasm(raw(a,lim),a): out.append((ins.address,ins.size,ins.mnemonic)); break
    return out[0] if out else None
# 抽 300 个扫描起点做一致性自检（正控：全部一致）
random.seed(20261130)
samp=random.sample(starts,300)
mis=0
for S in samp:
    d=dec_at(S)
    if not d or d[0]!=S or d[1]!=bm[S]: mis+=1
print('sampled starts',len(samp),'inconsistent',mis)
# 失步候选（反向判据）：对 42 个被吞目标与所有 8 字节对齐的 .text 位置，看 S-1 是否可解码且跨过 S
mis_pairs=[]
for G in [int(x,16) for x in json.load(open(BASE+"/_r262_r17/m7_desync_strict.json"))["missed"]]:
    hs=starts[bisect.bisect_right(starts,G)-1]
    mis_pairs.append((hex(G),hex(hs),G-hs,bm[hs],raw(hs,bm[hs]).hex()))
print('swallowed',len(mis_pairs))
# 独立上界估计：用 objdump 文本里出现的 .byte / (bad) 指示（扫描把某些字节当成非法指令）
bad=[(a,INS[a][1]) for a in starts if '(bad)' in INS[a][1] or INS[a][1].startswith('.byte')]
print('bad/byte pseudo-insns',len(bad),bad[:6])
sel={"exe_sha256":SHA,"sompled_starts":len(samp),"sampled_inconsistent":mis,
     "swallowed":len(mis_pairs),"swallowed_head":mis_pairs[:5],
     "bad_pseudo":len(bad),"bad_head":[[hex(a),t] for a,t in bad[:6]]}
print(json.dumps(sel,indent=1)[:1200])
json.dump({"selftest":sel,"swallowed":mis_pairs,"bad":[[hex(a),t] for a,t in bad]},
          open(BASE+"/_r262_r17/m14_desync_upper.json","w"),indent=1)
