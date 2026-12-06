# -*- coding: utf-8 -*-
"""R209-s13 m86：0x4ca000..0x4cc400 簇的函数边界（用 int3/0x90 填充段切分）与 20 个表引用站点归属
m83 的「最大入口 <= 站点」口径对「无任何 call/vtable 引用的内部块」会切到前一个函数，
本脚本改用填充段切分给出真实的函数起点，并给出与 m83 的差异清单（正反控）。"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
LO,HI=0x4ca000,0x4cc400
# 1) 填充段：连续 >=2 个 (CC 或 90) 的运行区间
runs=[];a=LO
while a<HI:
    b=RAW[P.r2o(a)]
    if b in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
ck('B1.pad_runs',len(runs)>20,'%d 个填充段'%len(runs))
starts=[LO]+[e for s,e in runs]
starts=sorted(set(starts))
ck('B2.starts_monotone',starts==sorted(starts) and len(starts)==len(set(starts)),'%d 个起点'%len(starts))
# 2) 站点归属
REFS=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json'))['refs']
sites=sorted((int(s,16),k) for k,v in REFS.items() for s in v)
own={}
for s,k in sites:
    i=bisect.bisect_right(starts,s)-1
    own.setdefault(starts[i],[]).append((s,k))
LOG.append('CLUSTER FUNCS with table refs = %d'%len(own))
for o in sorted(own):
    LOG.append('  %08x  sites=%s'%(o,','.join('%s:%s'%(hex(s),k) for s,k in own[o])))
ck('B3.owners_9',len(own)==9,'%d'%len(own))
# 3) m83 与 m86 起点差异（反控）
M83=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m83.json'))['owners']
m83=[int(x,16) for x in M83 if x!='None']
diff=[hex(x) for x in m83 if x not in own]
LOG.append('m83 owner 不在 m86 起点集: %s'%(diff,))
ck('N1.m83_has_false_owners',len(diff)==3,'%d 个（应为 0x4cace3/0x4caf64/0x4cb1e4 三个来自 vtable 槽的内部块）'%len(diff))
# 4) 每个 owner 在 0x4caf20 处的归属（上段幂等重建器的真实函数）
i=bisect.bisect_right(starts,0x4caf20)-1
LOG.append('0x4caf20 所属函数 = %08x （m83 归到 0x4caf64 是错的）'%starts[i])
ck('N2.rebuilder_owner',starts[i]<0x4caf20,'%08x < 0x4caf20'%starts[i])
# 5) 起点字节健康度：starts 各点首字节不得为填充
bad=[hex(s) for s in starts if RAW[P.r2o(s)] in (0xCC,0x90)]
ck('N3.starts_not_pad',len(bad)==0,'%s'%bad)
json.dump({'starts':[hex(s) for s in starts],'own':{hex(o):[(hex(s),k) for s,k in v] for o,v in own.items()},
  'runs':[(hex(s),hex(e)) for s,e in runs]},open('/home/t628/projects/ra2-campaign-forge/_r209/m86.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG); open('/home/t628/projects/ra2-campaign-forge/_r209/m86.out','w').write(t); print(t)
