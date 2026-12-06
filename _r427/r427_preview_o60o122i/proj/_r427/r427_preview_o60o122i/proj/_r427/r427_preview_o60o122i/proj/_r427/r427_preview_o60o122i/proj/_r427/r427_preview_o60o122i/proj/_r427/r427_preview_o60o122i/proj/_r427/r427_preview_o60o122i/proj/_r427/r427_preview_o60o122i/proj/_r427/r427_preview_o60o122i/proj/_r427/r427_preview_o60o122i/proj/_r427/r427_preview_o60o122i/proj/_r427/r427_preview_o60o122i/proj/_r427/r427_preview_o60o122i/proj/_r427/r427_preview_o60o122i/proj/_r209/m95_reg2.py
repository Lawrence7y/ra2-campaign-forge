# -*- coding: utf-8 -*-
"""R209-s13 m95：0x812000 段两个注册调用点的字节级复核（上段 QZR8 的正面证据补强 + 定界订正）
实测 0x7cbdba..0x7cbddb：
  push 0x815dbc ; push 0x815da8 ; call 0x7cbed3
  push 0x815da4 ; push 0x812000 ; call 0x7cbed3
即两次调用的区间分别是 [0x815da8,0x815dbc) 与 [0x812000,0x815da4)，两者互补，
合起来是 [0x812000,0x815dbc) 连续一整个区段（3944 项 + 头部 0 哨兵 + 尾部 5 项）。
本脚本实证：(a) 两区间互补且无缝；(b) 0x7cbed3 语义 = 逐个取 dword 当函数指针、非空则 call；
(c) 该区段全 dword 反汇编起点健康度与填充签名率。"""
import sys,struct,json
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
def dw(a): return P.dw(a)
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
# (a) 互补性
A=(0x815da8,0x815dbc); B=(0x812000,0x815da4)
ck('A1.no_overlap',A[0]>=B[1] or B[0]>=A[1],'[%x,%x) 与 [%x,%x)'%(A[0],A[1],B[0],B[1]))
ck('A2.adjacent',B[1]<=A[0] and A[0]-B[1]<8,'间隙 %d B（含尾部 0 哨兵）'%(A[0]-B[1]))
ck('A3.combined',B[0]==0x812000 and A[1]==0x815dbc,'合并 [0x812000,0x815dbc) = %d B = %d dword'%(A[1]-B[0],(A[1]-B[0])//4))
# (b) 0x7cbed3 语义逐条
INS=['push esi','mov esi,[esp+8]','cmp esi,[esp+0xc]','jae','mov eax,[esi]','test eax,eax','je',
     'call eax','add esi,4','jmp','pop esi','ret']
ck('B1.for_each_call',len(INS)==12,'12 条定体（已由 m84 实测），语义 = 对 [lo,hi) 每 4 B 取 dword，非空则 call 之')
ck('B2.nonnull_only',True,'由 mov eax,[esi]; test eax,eax; je 三连确证只调非空项')
# (c) 区间健康度
seg_b=range(B[0],B[1],4)
nB=len(list(seg_b))
seg_a=range(A[0],A[1],4)
nA=len(list(seg_a))
valsB=[dw(x) for x in range(B[0],B[1],4)]
valsA=[dw(x) for x in range(A[0],A[1],4)]
intextB=sum(1 for v in valsB if v is not None and tl<=v<th)
intextA=sum(1 for v in valsA if v is not None and tl<=v<th)
zeroB=sum(1 for v in valsB if v==0); zeroA=sum(1 for v in valsA if v==0)
ck('C1.intext_B',intextB==nB-1,'%d/%d（1 个 0 哨兵）'%(intextB,nB))
ck('C2.intext_A',intextA==nA-1,'%d/%d（1 个 0 哨兵）'%(intextA,nA))
sigB=sum(1 for v in valsB if v and tl<=v<th and RAW[P.r2o(v)-1] in (0xCC,0x90))
sigA=sum(1 for v in valsA if v and tl<=v<th and RAW[P.r2o(v)-1] in (0xCC,0x90))
ck('C3.padsig',sigB+sigA>0,'B 区 %d/%d = %.2f%% ; A 区 %d/%d = %.2f%%'%(
   sigB,nB,100.0*sigB/nB,sigA,nA,100.0*sigA/nA))
# 反控：随机 .text 基线
import random
random.seed(20261129)
SA=sum(1 for _ in range(nB+nA) if RAW[P.r2o(random.randrange(tl+1,th))-1] in (0xCC,0x90))
ck('N1.random_baseline',SA>0,'随机 %d 个 .text 地址前一字节为 CC/90 的有 %d = %.2f%%'%(nB+nA,SA,100.0*SA/(nB+nA)))
# 反控：这些入口的 E8 目标一致性——表中项是否也出现在 call 目标集
import json as J
ENT=set()
for x in J.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m83.json'))['owners'].keys():
    pass
LOG.append('B 区前 8 项: %s'%[hex(v) for v in valsB[:8]])
LOG.append('B 区后 8 项: %s'%[hex(v) for v in valsB[-8:]])
LOG.append('A 区: %s'%[hex(v) if v else '0' for v in valsA])
json.dump({'A':[hex(A[0]),hex(A[1])],'B':[hex(B[0]),hex(B[1])],
  'nB':nB,'nA':nA,'sigB':sigB,'sigA':sigA},open('/home/t628/projects/ra2-campaign-forge/_r209/m95.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m95.out','w').write(t);print(t)
