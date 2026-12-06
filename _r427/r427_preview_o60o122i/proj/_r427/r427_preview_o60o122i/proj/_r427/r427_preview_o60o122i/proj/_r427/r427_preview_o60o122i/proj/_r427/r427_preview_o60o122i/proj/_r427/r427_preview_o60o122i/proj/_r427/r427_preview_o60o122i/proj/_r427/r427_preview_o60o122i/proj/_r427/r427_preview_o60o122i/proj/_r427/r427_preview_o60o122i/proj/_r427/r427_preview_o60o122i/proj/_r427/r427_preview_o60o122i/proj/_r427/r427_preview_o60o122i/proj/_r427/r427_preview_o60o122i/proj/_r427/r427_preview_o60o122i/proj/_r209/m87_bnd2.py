# -*- coding: utf-8 -*-
"""R209-s13 m87：0x4ca000..0x4cc400 簇函数边界裁决（两种口径冲突）
口径A(m83)：入口集 = .text 全部 E8/E9 目标 ∪ .rdata/.data 指向 .text 的 dword 值（取 <= 站点的最大者）
口径B(m86)：入口集 = 连续 >=2 个 (CC|90) 填充段的末端
裁决判据：线性解码自洽 —— 从某起点线性解码，必须「恰好"落在下一个填充段起点（解码边界一致），
且不得踩入填充段内部。对每个起点统计自洽率。另对争议地址给出引用它的数据 dword 上下文。
"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32)
LO,HI=0x4ca000,0x4cc400
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
# 填充段
runs=[];a=LO
while a<HI:
    if RAW[P.r2o(a)] in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
R={s:e for s,e in runs}
def decode_to(a,limit=400):
    """从 a 线性解码直到碰到填充段起点；返回(结束地址, 是否踩进填充段内部/越界, 条数)"""
    cur=a;n=0
    while cur<HI and n<limit:
        if cur in R and cur!=a: return (cur,False,n)   # 干净收束
        if cur in R and cur==a: return (cur,True,n)     # 起点即在填充段（不合理）
        o=P.r2o(cur)
        ins=next(md.disasm(RAW[o:o+15],cur,count=1),None)
        if ins is None: return (cur,True,n)
        cur+=ins.size;n+=1
    return (cur,True,n)
A=sorted([int(x,16) for x in json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m83.json'))['owners'] if x!='None'])
B=sorted(s for s in [LO]+[e for s,e in runs])
# 收紧 B：去掉起点本身落在填充段内的
Bt=[s for s in B if s not in R]
LOG.append('口径A 起点 %d 个: %s'%(len(A),[hex(x) for x in A]))
LOG.append('口径B 起点 %d 个（已剔除落在填充段内的）'%len(Bt))
for nm,S in (('A',A),('B',Bt)):
    okA=badA=0
    for s in S:
        e,bad,n=decode_to(s)
        if bad: badA+=1
        else: okA+=1
    LOG.append('  口径%s 自洽 %d / 不自洽 %d'%(nm,okA,badA))
# 争议地址的引用上下文
DIS=[0x4cace3,0x4caf64,0x4cb150,0x4cb1e4]
for d in DIS:
    pat=struct.pack('<I',d); locs=[]
    for nm in ('.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        s=o0
        while True:
            s=RAW.find(pat,s,o1)
            if s<0: break
            locs.append(lo+(s-o0)); s+=1
    ctx=[]
    for a2 in locs[:4]:
        nb=[P.dw(a2-4*k) for k in (2,1,-1,-2)]
        isnum=[(v is not None and not (P.B['.text']['lo']<=v<P.B['.text']['hi_file'])) for v in nb]
        ctx.append('%08x(nbrs=%s all_nontext=%s)'%(a2,[hex(v) if v is not None else 'None' for v in nb],all(isnum)))
    LOG.append('争议 %08x 被 %d 个数据 dword 引用: %s'%(d,len(locs),' | '.join(ctx)))
    # 反控：真实函数入口（有 491 次 call 的 0x4cac40）的引用数
# 反控
for t in (0x4cac40,0x4cad00):
    pat=struct.pack('<I',t);cnt=0
    for nm in ('.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        s=o0
        while True:
            s=RAW.find(pat,s,o1)
            if s<0: break
            cnt+=1; s+=1
    LOG.append('对照 真入口 %08x 数据 dword 引用 %d 处'%(t,cnt))
json.dump({'A':[hex(x) for x in A],'B':[hex(x) for x in Bt],'runs':[(hex(s),hex(e)) for s,e in runs]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m87.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG); open('/home/t628/projects/ra2-campaign-forge/_r209/m87.out','w').write(t); print(t)
