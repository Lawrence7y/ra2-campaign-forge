# -*- coding: utf-8 -*-
"""R209-s12 m75：订正上一段「.data 6914 项函数入口序列」的判据口径。
   实测：0x86e0d8..0x874cdc 只是 .data 中一条 16384 项 / 0x10000 B 严格递增 dword 块的
   「值落在 .text 内」子段；块基址 0x8650bc、末项 0x8750b8。
   本套件：① 全 .data 无过滤极大严格递增段普查；② 目标块逐项刻画；
   ③ 该块与 .text 子段的关系反控；④ 块基址引用扫描；⑤ 上一段 P1 六项正控复现。"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))

DLO=P.B['.data']['lo']; DHI=P.B['.data']['hi_file']
o0=P.r2o(DLO); NW=(P.r2o(DHI-1)+1-o0)//4
V=[struct.unpack_from('<I',RAW,o0+4*i)[0] for i in range(NW)]
def va_of(i): return DLO+4*i
def idx_of(va): return (va-DLO)//4
def where(v): return P.where(v)

# ---------- ① 无过滤极大严格递增段（长度 >= 32）----------
runs=[]
i=0
while i<NW:
    j=i
    while j+1<NW and V[j+1]>V[j]: j+=1
    if j-i+1>=32: runs.append((i,j))
    i=j+1
print('== .data dword 总数 %d（0x%08x..0x%08x）'%(NW,DLO,DHI-4))
print('== 无过滤极大严格递增段（>=32 项）共 %d 条'%len(runs))
for a,b in sorted(runs,key=lambda r:-(r[1]-r[0]))[:12]:
    st=[V[k+1]-V[k] for k in range(a,b)]
    print('   idx %6d..%6d  n=%5d  va 0x%08x..0x%08x  val 0x%08x..0x%08x  step %d..%d'%(
        a,b,b-a+1,va_of(a),va_of(b),V[a],V[b],min(st),max(st)))

# ---------- ② 目标块刻画 ----------
TB=0x8650bc; TE=0x8750b8
ia,ib=idx_of(TB),idx_of(TE)
n=ib-ia+1
ck('B1.len_0x10000', (TE-TB)+4==0x10000, 'bytes=%d'%((TE-TB)+4))
ck('B2.count_16384', n==16384, 'n=%d'%n)
blk=V[ia:ib+1]
st=[blk[k+1]-blk[k] for k in range(n-1)]
ck('B3.strict_inc', all(x>0 for x in st), 'min_step=%d'%min(st))
ck('B4.unique', len(set(blk))==n, 'uniq=%d'%len(set(blk)))
ck('B5.first_zero', blk[0]==0, '0x%08x'%blk[0])
ck('B6.last_0x7ffdff', blk[-1]==0x7ffdff, '0x%08x'%blk[-1])
ck('B7.step_range', (min(st),max(st))==(362,724), 'step %d..%d'%(min(st),max(st)))
# 边界：块外紧邻元素必须破坏严格递增（证明极大性）
ck('B8.left_break', ia==0 or V[ia-1]>=V[ia], 'left 0x%08x vs 0x%08x'%(V[ia-1] if ia else 0,V[ia]))
ck('B9.right_break', ib==NW-1 or V[ib+1]<=V[ib], 'right 0x%08x vs 0x%08x'%(V[ib+1] if ib<NW-1 else 0,V[ib]))
# 与 512 线性基线的残差
res=[blk[k]-512*k for k in range(n)]
print('   残差 min=%d max=%d 首尾=%d,%d'%(min(res),max(res),res[0],res[-1]))
ck('B10.resid_tail', res[-1]==-1 and res[0]==0, 'res0=%d resN=%d'%(res[0],res[-1]))
ck('B11.resid_dips', min(res)<-100000, 'min=%d'%min(res))

# ---------- ③ 与上一段 .text 子段的关系 ----------
TL,TH=P.B['.text']['lo'],P.B['.text']['hi_file']
txt=[k for k in range(n) if TL<=blk[k]<TH]
ck('C1.text_count_6914', len(txt)==6914, 'n=%d'%len(txt))
ck('C2.text_contiguous', txt==list(range(txt[0],txt[-1]+1)), 'idx %d..%d'%(txt[0],txt[-1]))
ck('C3.text_subseg_va', (va_of(ia+txt[0]),va_of(ia+txt[-1]))==(0x86e0d8,0x874cdc),
   '0x%08x..0x%08x'%(va_of(ia+txt[0]),va_of(ia+txt[-1])))
ck('C4.text_boundary_is_filter', blk[txt[0]-1]==0x400fff and blk[txt[-1]+1]==0x7e101f,
   'prev 0x%08x next 0x%08x'%(blk[txt[0]-1],blk[txt[-1]+1]))
ck('C5.prev_below_text_base', blk[txt[0]-1]<TL, '0x%08x < 0x%08x'%(blk[txt[0]-1],TL))
ck('C6.next_above_text_hi', blk[txt[-1]+1]>=TH, '0x%08x >= 0x%08x'%(blk[txt[-1]+1],TH))
wh=collections.Counter(where(x) for x in blk)
print('   块内按 where 分布 %s'%dict(wh))
ck('C7.three_way_split', sum(wh.values())==16384, str(dict(wh)))
ck('C8.global_max_runs_ge32_not_1', len(runs)!=1, 'runs>=32 = %d'%len(runs))
# 反控：若按上一段口径（只保留 .text 值）再求段，则得到 6914 这一「伪段」
sub=[x for x in blk if TL<=x<TH]
ck('N1.filtered_artifact', all(sub[k+1]>sub[k] for k in range(len(sub)-1)) and len(sub)==6914,
   'filtered n=%d still inc=True'%len(sub))
# 反控：混入一个非 .text 值后段应分裂
mut=blk[:]; mut[txt[0]-1]=0x00100000
def longest_inc(seq):
    best=0;cur=1
    for k in range(1,len(seq)):
        cur=cur+1 if seq[k]>seq[k-1] else 1
        best=max(best,cur)
    return best
ck('N2.mutation', longest_inc(mut)<16384, 'longest=%d'%longest_inc(mut))

# ---------- ④ 块基址/首项引用扫描 ----------
def refs(t):
    out=[]
    for nm in ('.text','.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];oo=P.r2o(lo)
        for off in range(oo,P.r2o(hi-1)+1-3,4):
            if struct.unpack_from('<I',RAW,off)[0]==t: out.append((nm,lo+(off-oo)))
    return out
for t,label in ((TB,'块基址'),(TE,'块末'),(0x86e0d8,'.text 子段首'),(0x874cdc,'.text 子段末')):
    r=refs(t)
    print('   引用 0x%08x(%s) -> %d %s'%(t,label,len(r),r[:5]))
# 订正（R209-s12 后段）：块基址并非无引用 —— 有 2 处，是 sqrt 表的两个消费者 0x4caf9a/0x4cb02a
# m75 的 refs() 是 4 字节对齐扫描，只能看到 2 处；字节级实为 4 处（另两处 imm 字段未对齐）
ck('D1.block_base_refs_aligned2', len(refs(TB))==2, 'aligned refs=%s'%[hex(o) for _,o in refs(TB)])
ck('D2.subseg_head_noref', len(refs(0x86e0d8))==0, '')

# ---------- ⑤ 上一段 P1 六项正控复现 ----------
ck('P1.start', va_of(ia+txt[0])==0x86e0d8, '')
ck('P1.end',   va_of(ia+txt[-1])==0x874cdc, '')
ck('P1.count', len(txt)==6914, '')
ck('P1.first', blk[txt[0]]==0x4012a9, '0x%08x'%blk[txt[0]])
ck('P1.last',  blk[txt[-1]]==0x7e0e1b, '0x%08x'%blk[txt[-1]])
ck('P1.steps', (min(blk[txt[0]+1+k]-blk[txt[0]+k] for k in range(len(txt)-1)),
                max(blk[txt[0]+1+k]-blk[txt[0]+k] for k in range(len(txt)-1)))==(515,683), '')

print('\n== ASSERT %d / FAIL %d'%(PASS+FAIL,FAIL))
for x in LOG: print(x)
json.dump({'data_dwords':NW,'runs_ge32':[[va_of(a),va_of(b),b-a+1] for a,b in runs],
  'block':{'start':TB,'end':TE,'count':n,'first':blk[0],'last':blk[-1],
           'step_min':min(st),'step_max':max(st),'resid_min':min(res),'resid_max':max(res),
           'where':dict(wh),'text_sub':[va_of(ia+txt[0]),va_of(ia+txt[-1]),len(txt)]},
  'refs':{'block_base':refs(TB),'block_end':refs(TE),'sub_head':refs(0x86e0d8),'sub_tail':refs(0x874cdc)},
  'pass':PASS,'fail':FAIL,'log':LOG},
 open('/home/t628/projects/ra2-campaign-forge/_r209/m75.json','w'),ensure_ascii=False,indent=1)
print('DONE')
