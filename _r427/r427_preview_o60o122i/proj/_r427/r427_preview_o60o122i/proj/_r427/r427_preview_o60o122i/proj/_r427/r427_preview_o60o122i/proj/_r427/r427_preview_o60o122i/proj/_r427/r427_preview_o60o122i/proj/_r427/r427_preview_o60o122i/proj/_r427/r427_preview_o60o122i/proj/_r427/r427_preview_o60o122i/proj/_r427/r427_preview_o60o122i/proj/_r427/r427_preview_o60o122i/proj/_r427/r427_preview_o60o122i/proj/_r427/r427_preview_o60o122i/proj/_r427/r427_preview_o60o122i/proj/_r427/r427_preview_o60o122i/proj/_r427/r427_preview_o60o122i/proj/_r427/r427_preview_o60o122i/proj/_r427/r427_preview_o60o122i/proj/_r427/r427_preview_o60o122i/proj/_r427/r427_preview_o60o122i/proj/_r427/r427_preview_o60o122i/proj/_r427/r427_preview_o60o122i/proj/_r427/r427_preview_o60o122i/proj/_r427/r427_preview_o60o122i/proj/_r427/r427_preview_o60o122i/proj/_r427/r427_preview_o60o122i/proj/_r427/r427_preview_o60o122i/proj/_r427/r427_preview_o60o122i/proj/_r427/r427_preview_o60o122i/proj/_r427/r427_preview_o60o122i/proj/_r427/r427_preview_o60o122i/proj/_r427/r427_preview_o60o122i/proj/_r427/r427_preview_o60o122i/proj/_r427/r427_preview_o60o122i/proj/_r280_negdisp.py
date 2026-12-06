# -*- coding: utf-8 -*-
"""R280 m35: 大尺度可失败判据「次视图真函数的 this 是子对象指针，用 -mdisp 回到完整对象」。
对全镜像每张 mdisp != 0 的视图的每个非 thunk 槽目标（去重函数），反汇编并统计内存操作数位移：
  HIT  : 存在位移 == -mdisp
  HITk : 存在位移 == -mdisp + k, k in {4,8,0x2c,0x118,0x1c,...}（记录集合）
  MISS : 完全没有负位移
反控：(a) 把 mdisp 换成随机另一个视图的 mdisp，命中率；
      (b) 主视图（mdisp==0）函数里出现负位移的比例（应低，且不可能是 0 位移）。
OOM 纪律：逐函数 disasm_lite，<=64KB 上限，命中后不保留对象。"""
import sys,struct,re,collections,random
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
md.detail=False
TIVFT=0x7f9594
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None or o+0xd8>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); tdn=nm(td)
        if not tdn: continue
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10))
def runlen(vt,limit=4000):
    k=0
    while k<limit:
        v=dw(vt+4*k)
        if v is None or sec_of(v)[0]!='.text': break
        k+=1
    return k
VT={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base+4,base+span-4,4):
        c=dw(va-4)
        if c in COLS and va not in VT and dw(va) is not None and sec_of(dw(va))[0]=='.text':
            VT[va]=c
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
def thunkish(f):
    o=sec_of(f)[1]
    if o is None: return True
    raw=B[o:o+16]
    return (raw[0]==0x81 and raw[1] in (0x6c,0xe9,0x6e)) or (raw[0]==0x83 and raw[1] in (0x6c,0xe9))
CACHE={}
def disps(f):
    """返回该函数体内所有内存操作数里出现的负位移集合（用 lite 反汇编 + 字节级位移提取保守法：
       直接用 objdump 太慢，这里用 lite 反汇编并解析 op_str 中的 '-' 十进制/十六进制位移）。"""
    if f in CACHE: return CACHE[f]
    o=sec_of(f)[1]
    if o is None: CACHE[f]=None; return None
    code=B[o:o+4096]
    neg=set()
    n=0
    for i in md.disasm_lite(code,f):
        a,sz,mn,ops=i
        n+=1
        if mn.startswith('ret') and n>1:
            break
        if mn=='int3' and n>1:
            break
        for tok in re.finditer(r'-\s*(0x[0-9a-f]+|\d+)',ops):
            v=int(tok.group(1),0)
            neg.add(-v)
    CACHE[f]=neg
    return neg
sec=[]   # (class, chd, mdisp, slot, target)
prim=[]  # (class, chd, slot, target)
for vt,c in VT.items():
    n=runlen(vt); m=COLS[c]['mdisp']
    for i in range(n):
        t=dw(vt+4*i)
        if thunkish(t): continue
        (sec if m!=0 else prim).append((COLS[c]['name'],COLS[c]['chd'],m,i,t))
uniq_sec={}
for cn,chd,m,i,t in sec: uniq_sec.setdefault((t,m),[]).append((cn,i))
p('N0 secondary-view non-thunk slots',len(sec),'distinct (target,mdisp) pairs',len(uniq_sec))
hit=miss=nodis=0; hitset=collections.Counter(); kinds=collections.Counter()
for (t,m),owners in uniq_sec.items():
    d=disps(t)
    if d is None: nodis+=1; continue
    if -m in d: hit+=1; hitset[m]+=1
    else:
        # 允许 -m + k 形式：检查是否存在 d 使 (d + m) 在 [0, 4096) 
        ks={d_+m for d_ in d if 0<d_+m<4096 and d_<0}
        if ks: kinds[m]+=1
        miss+=1
p('N1 HIT (disp == -mdisp exactly)',hit)
p('N2 MISS',miss,'  (of MISS, count having -mdisp+k form for 0<k<4096:',sum(kinds.values()),')')
p('N3 no-disasm',nodis)
p('N4 hit distribution by mdisp',dict(sorted(hitset.items())))
tot_by=collections.Counter(m for (t,m) in uniq_sec)
p('N4b (target,mdisp) pairs per mdisp',dict(sorted(tot_by.items())))
p('N4c hit rate per mdisp',{m:'%d/%d'%(hitset.get(m,0),tot_by[m]) for m in sorted(tot_by)})
random.seed(280)
mds=sorted({m for (t,m) in uniq_sec})
ctrl=0; ctrl_tot=0
for (t,m),owners in uniq_sec.items():
    d=disps(t)
    if d is None: continue
    mm=random.choice([x for x in mds if x!=m])
    ctrl_tot+=1
    if -mm in d: ctrl+=1
p('N5 control: disp == -random-other-mdisp  count',ctrl,'/',ctrl_tot)
# 主视图对照
pu={}
for cn,chd,m,i,t in prim: pu.setdefault(t,[]).append((cn,i))
p('N6 primary-view distinct targets',len(pu))
negprim=0; totprim=0
for t in pu:
    d=disps(t)
    if d is None: continue
    totprim+=1
    if d: negprim+=1
p('N7 primary-view functions containing ANY negative displacement',negprim,'/',totprim)
p('N8 primary-view functions containing disp == -4 (would be spurious)',sum(1 for t in pu if disps(t) and -4 in disps(t)),'/',totprim)
p('N9 examples of HIT:')
shown=0
for (t,m),owners in uniq_sec.items():
    d=disps(t)
    if d and -m in d and shown<10:
        p('    %s mdisp=%d target=%s owners=%s  negdisps=%s'%(owners[0][0],m,hex(t),owners[:2],sorted(x for x in d if x<0)[:6]))
        shown+=1
open('_r280/negdisp.txt','w').write('\n'.join(P)+'\n')
