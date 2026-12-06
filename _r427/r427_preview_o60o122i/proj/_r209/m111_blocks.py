# -*- coding: utf-8 -*-
"""R209-s13 m111：权威裁决（改为「按填充段分块解码」，规避 disasm_lite 全段不重同步的已知缺陷）
背景：R208 已实测 disasm_lite 自 .text 起点线性扫 4 MB 只得 1,150,117 条（真值约 1,394,134），
因为一旦踩进数据就永久失步。m110 因此在本簇内一个表引用站点都没扫到（0/23）。
本脚本：先按「>=1 字节 0xCC/0x90 填充」把 .text 切成块，逐块自块首解码；正控 = 本簇站点数
必须与「独立小范围线性解码」结果一致。"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl,th=P.B['.text']['lo'],P.B['.text']['hi_file']
TABLES=[(0x84f084,0x8610a8),(0x8650bc,0x8750bc)]
def in_table(a): return any(lo<=a<hi for lo,hi in TABLES)
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
HEX={('%x'%k):v for k,v in BASES.items()}
def scan(lo,hi):
    out=[]
    for ins in md.disasm_lite(RAW[P.r2o(lo):P.r2o(hi-1)+1],lo):
        addr,size,mn,ops=ins
        out.append((addr,mn,ops))
    return out
# ---- 正控：本簇小范围独立线性解码 ----
CL=[]
for ins in md.disasm_lite(RAW[P.r2o(0x4ca000):P.r2o(0x4cc3ff)+1],0x4ca000):
    CL.append((ins[0],ins[2],ins[3]))
def sites_of(lst):
    r=[]
    for addr,mn,ops in lst:
        if '[' in ops:
            i=ops.find('['); j=ops.find(']',i)
            if j>i:
                for tok in ops[i+1:j].replace('*4','').split('+'):
                    tok=tok.strip().replace(' ','')
                    if tok.startswith('0x') and tok[2:] in HEX:
                        r.append((addr,HEX[tok[2:]])); break
    return r
cl_sites=sorted(set(sites_of(CL)))
ck('P1.cluster_sites_15',len(cl_sites)==15,'本簇独立线性解码得 %d 站点'%len(cl_sites))
# ---- 分块解码全 .text ----
blocks=[];a=tl
while a<th:
    if RAW[P.r2o(a)] in (0xCC,0x90): a+=1; continue
    s=a
    while a<th and RAW[P.r2o(a)] not in (0xCC,0x90): a+=1
    blocks.append((s,a))
ck('B1.blocks',len(blocks)>3000,'%d 个块'%len(blocks))
callt=set(); all_sites=[]; nins=0
for s,e in blocks:
    body=scan(s,e)
    nins+=len(body)
    for addr,mn,ops in body:
        if mn=='call' and ops.startswith('0x') and ',' not in ops and ':' not in ops:
            try: t=int(ops,16)
            except ValueError: continue
            if tl<=t<th: callt.add(t)
    all_sites.extend(sites_of(body))
all_sites=sorted(set(all_sites))
ck('B2.nins',nins>1300000,'分块解码共 %d 条（disasm_lite 全段单遍只得 1,150,117）'%nins)
ck('B3.callt',len(callt)>10000,'%d 个 call 目标'%len(callt))
ck('B4.sites_23',len(all_sites)==23,'%d 个表引用站点（m81 报 20，漏 3）'%len(all_sites))
ck('P2.cluster_match',[x for x in all_sites if 0x4ca000<=x[0]<0x4cc400]==cl_sites,
   '全段分块与簇内独立解码在本簇一致')
from collections import Counter
c=Counter(n for _,n in all_sites); LOG.append('站点分布: %s'%dict(c))
# ---- 干净槽值（排除数据表）----
slot=set(); polluted=0
for nm in ('.rdata','.data'):
    lo,hi=P.B[nm]['lo'],P.B[nm]['hi_file']; a=lo
    while a+4<=hi:
        v=P.dw(a)
        if v is not None and tl<=v<th:
            if in_table(a): polluted+=1
            else: slot.add(v)
        a+=4
ck('E3.slot',len(slot)>1000,'干净槽值 %d；排除表内 dword %d'%(len(slot),polluted))
ENT=sorted(callt|slot)
ck('E4.ent',len(ENT)<60000,'入口 %d'%len(ENT))
own={}
for s,nm in all_sites:
    o=ENT[bisect.bisect_right(ENT,s)-1]; own.setdefault(o,[]).append((s,nm))
ck('O1.owners',len(own)>=15,'%d 个 owner 函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(own): LOG.append('  %08x %s'%(o,','.join('%s@%s'%(n,hex(s)) for s,n in own[o])))
ck('N1.4cb150_entry',0x4cb150 in callt,'0x4cb150 是 call 目标')
ck('N2.not_entry',all(t not in callt and t not in slot for t in (0x4cace3,0x4caf64,0x4cb1e4)),
   '三个 sqrt 表数值非入口')
json.dump({'nins':nins,'blocks':len(blocks),'callt':len(callt),'slot':len(slot),'ent':len(ENT),
  'sites':[[hex(s),n] for s,n in all_sites],'dist':dict(c),
  'owners':{hex(o):[[hex(s),n] for s,n in v] for o,v in own.items()}},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m111.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m111.out','w').write(t);print(t)
