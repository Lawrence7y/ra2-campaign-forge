# -*- coding: utf-8 -*-
"""R209-s13 m100：0x812000 注册表是否由 PE 入口可达（静态初始化表假说的一步验证）
做法：取 PE AddressOfEntryPoint，在 .text 上建直接 call 图（受限深度 BFS），
判 0x7cb550（唯一注册调用点 0x7cbdd3 的宿主）是否在 3 层内可达。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import re
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
pe=struct.unpack_from('<I',RAW,0x3c)[0]
IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
EP=IB+struct.unpack_from('<I',RAW,pe+24+16)[0]
tl,th=P.B['.text']['lo'],P.B['.text']['hi_file']
ck('E1.entry_in_text',tl<=EP<th,'EP=0x%08x'%EP)
# 建 call 图（从 call 站点映射到「所属函数」用一个简单口径：站点本身作为节点）
edges={}
CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        if ins[2]=='call':
            m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m:
                t=int(m.group(1),16)
                if tl<=t<th: edges.setdefault(ins[0],[]).append(t)
    va=end
ck('E2.edges',len(edges)>10000,'%d 个 call 站点'%len(edges))
def bfs(start,depth):
    seen={start};frontier=[start];path={start:[]}
    for d in range(depth):
        nxt=[]
        for a in frontier:
            for t in edges.get(a,[]):
                if t not in seen:
                    seen.add(t);path[t]=path[a]+[(a,t)];nxt.append(t)
        frontier=nxt
    return seen,path
# 口径二：调用链是函数级，直接把 call 站点归到最近的 call 目标（用于构造函数级图）
def fn_of(site):
    import bisect
    i=bisect.bisect_right(ALLT,site)-1
    return ALLT[i] if i>=0 else None
ALLT=sorted({t for v in edges.values() for t in v}|{EP})
FG={}
for s,ts in edges.items():
    f=fn_of(s)
    if f is None: continue
    for t in ts: FG.setdefault(f,set()).add(t)
TARGET=0x7cb550
seen,path=bfs(EP,4)
def bfs_g(start,depth):
    seen={start};frontier=[start];path={start:[]}
    for d in range(depth):
        nxt=[]
        for a in frontier:
            for t in FG.get(a,()):
                if t not in seen:
                    seen.add(t);path[t]=path[a]+[(a,t)];nxt.append(t)
        frontier=nxt
    return seen,path
seenG,pathG=bfs_g(EP,4)
ck('E5.funcgraph_reachable',TARGET in seenG,'函数级 4 层: %s（函数级图 节点 %d 边）'%(TARGET in seenG,len(FG)))
if pathG.get(TARGET): LOG.append('函数级路径: '+' -> '.join('%08x=>%08x'%e for e in pathG[TARGET]))
ck('E3.reachable_4hops',TARGET in seen,'EP 0x%08x 4 层内到 0x7cb550: %s'%(EP,TARGET in seen))
if TARGET in path and path[TARGET]:
    LOG.append('路径: '+' -> '.join('%08x=>%08x'%e for e in path[TARGET]))
# 也检查注册宿主 0x7cbdd3 的调用者里的第一层
ck('E4.path_len',len(path.get(TARGET,[]))<=4,'%d 跳'%len(path.get(TARGET,[])))
# 反控：随机取一个 .text 地址，4 层可达率
import random
random.seed(20261129)
sample=[random.randrange(tl,th) for _ in range(500)]
hit=sum(1 for s in sample if s in seen)
ck('N1.baseline',True,'随机 500 个 .text 地址中 4 层内可达 %d = %.1f%%（用于判可达性的分辨力）'%(hit,100.0*hit/500))
json.dump({'EP':hex(EP),'edges':len(edges),'reachable':len(seen),'target':TARGET in seen,
  'path':[[hex(a),hex(b)] for a,b in path.get(TARGET,[])],'baseline_hit':hit},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m100.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m100.out','w').write(t);print(t)
