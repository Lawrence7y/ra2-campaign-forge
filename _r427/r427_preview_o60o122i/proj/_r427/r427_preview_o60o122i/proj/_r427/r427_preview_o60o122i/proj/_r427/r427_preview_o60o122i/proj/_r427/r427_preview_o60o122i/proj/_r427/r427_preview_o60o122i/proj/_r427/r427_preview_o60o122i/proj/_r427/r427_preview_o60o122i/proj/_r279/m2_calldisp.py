# -*- coding: utf-8 -*-
"""R279 m2: 间接调用位移谱 vs RTTI mdisp 视图偏移集合（富集检验）。
问题：调用方在 `call/jmp dword ptr [reg+disp]` 里用的 disp，是不是就是 R276 的
COL+4=mdisp 视图偏移集合？若是，mdisp 得到第三条独立证据线（前两条是 COL+4==0 与
每接口槽数恒定）。
口径：.text VA 0x401000 vsize 0x3df38d 按 64KB 分块、skipdata=True、detail=True，
合成数据指令按 mnemonic 首字符 '.' 跳过（否则 CsError）。"""
import sys,struct,collections,random
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s); OUT.append(s)

import re
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
MD=collections.Counter(c['off'] for c in COLS.values())
MDset=set(MD)
p('M0 COLs',len(COLS),'vtables',len(VTS))
p('M0 mdisp histogram (COL+4)',sorted(MD.items()))
prim=MD.get(0,0); p('M0 primary(offset 0) COLs',prim,'secondary COLs',len(COLS)-prim,'distinct nonzero mdisp',len(MDset-{0}))

TEXT_BASE,TEXT_VS,RAW,RSZ=0x401000,0x3df38d,0x1000,0x3e0000
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=True
CH=64*1024
hist=collections.Counter(); tot=0; ind=0; synth=0; cs_err=0
forms=collections.Counter()
for pos in range(0,TEXT_VS,CH):
    n=min(CH,TEXT_VS-pos)
    for ins in md.disasm(B[RAW+pos:RAW+pos+n],TEXT_BASE+pos):
        tot+=1
        if ins.mnemonic.startswith('.'): synth+=1; continue
        if ins.mnemonic not in ('call','jmp'): continue
        try: ops=ins.operands
        except Exception: cs_err+=1; continue
        if not ops: continue
        op=ops[0]
        if op.type!=3: continue          # X86_OP_MEM=3
        m=op.mem
        if m.base==0: forms['abs']+=1; continue
        if m.index!=0: continue
        ind+=1
        d=m.disp
        forms['reg']+= 1 if d==0 else 0
        forms['disp']+= 1 if d!=0 else 0
        hist[d]+=1
p('M1 total insns',tot,'synthetic',synth,'cs_error',cs_err,'indirect call/jmp [reg(+disp)] sites',ind)
p('M1 forms',dict(forms))
neg=sum(v for k,v in hist.items() if k<0)
p('M2 negative disp sites',neg,'distinct disp buckets',len(hist))
p('M2 top20 disp',[(hex(k),v) for k,v in hist.most_common(20)])
p('M2 bucket-alignment: disps divisible by 4',sum(1 for k in hist if k%4==0),'/',len(hist))

hit={k:hist[k] for k in hist if k in MDset}
p('M3 sites whose disp IS an mdisp value:',sum(hit.values()),'of',ind,
  '=%.2f%%'%(100.0*sum(hit.values())/ind))
p('M3 distinct mdisp hit',len(hit),'of',len(MDset & set(hist)))
p('M3 per-mdisp detail (mdisp, COL count, call sites) top30 by sites:')
for k,v in sorted(hit.items(),key=lambda x:-x[1])[:30]:
    p('   ',k,MD.get(k,0),v)
# baseline: distribution of disp over ALL 4-multiple values in a plausible range
allal=sum(v for k,v in hist.items() if k%4==0)
allal_hit=sum(v for k,v in hit.items() if k%4==0)
p('M4 aligned sites',allal,'aligned&in-mdisp',allal_hit,'=%.2f%%'%(100.0*allal_hit/allal))
# random control: same number of distinct buckets sampled from observed 4-mult buckets
random.seed(279)
buck=[k for k in hist if k%4==0]
zs=[]
for _ in range(200):
    s=random.sample(buck,min(len(MDset&set(hist)),len(buck)))
    zs.append(sum(hist[k] for k in s))
zs.sort()
p('M5 random-%d-bucket control: sites distribution min/med/max'%len(MDset&set(hist)),zs[0],zs[len(zs)//2],zs[-1],' observed',allal_hit)
# exclusive: how concentrated
p('M6 mdisp-set sites as share of aligned sites vs baseline share of those buckets',
  '%.2f%%'%(100.0*allal_hit/allal), 'vs %.2f%%'%(100.0*sum(hist[k] for k in MDset if k%4==0)/allal*len(MDset & set(hist))) )
open('_r279/m2.txt','w').write('\n'.join(OUT)+'\n')
