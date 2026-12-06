# -*- coding: utf-8 -*-
"""R209-s13 m88：追踪 0x86f460 附近那条 .data 地址表（m87 意外发现）
给出口径：极大严格递增 dword 运行段（长度 >= 8），定位包含 0x86f460 的段；
统计项数/首末/步长/是否全 .text/填充签名率/imm32 边界引用/消费者。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
DLO=P.B['.data']['lo']; DHI=P.B['.data']['hi_file']
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
def dw(a):
    o=P.r2o(a); return None if o is None else struct.unpack_from('<I',RAW,o)[0]
# 全部极大严格递增运行段（dword 对齐，长度>=8）
runs=[];a=DLO
prev=None;start=None;cnt=0
while a+4<=DHI:
    v=dw(a)
    ok=(v is not None and tl<=v<th)
    if ok and (prev is None or v>prev):
        if start is None: start=a;cnt=1
        else: cnt+=1
    elif ok and prev is not None and v<=prev:
        if start is not None and cnt>=8: runs.append((start,a,cnt))
        start=a;cnt=1
    else:
        if start is not None and cnt>=8: runs.append((start,a,cnt))
        start=None;cnt=0
    prev=v if ok else None
    a+=4
if start is not None and cnt>=8: runs.append((start,a,cnt))
LOG.append('全 .data 极大严格递增 .text 值段(len>=8) 共 %d 条'%len(runs))
big=sorted(runs,key=lambda r:-r[2])[:8]
for s,e,c in big: LOG.append('  %08x..%08x  %d 项  首=%08x 末=%08x'%(s,e,c,dw(s),dw(e-4)))
# 定位 0x86f460 所在段
T=0x86f460
hit=[r for r in runs if r[0]<=T<r[1]]
ck('T1.contained',len(hit)==1,'%s'%[(hex(s),hex(e),c) for s,e,c in hit])
s,e,c=hit[0]
vals=[dw(x) for x in range(s,e,4)]
steps=[vals[i+1]-vals[i] for i in range(len(vals)-1)]
ck('T2.monotone',all(x>0 for x in steps),'min=%d max=%d'%(min(steps),max(steps)))
ck('T3.all_text',all(tl<=v<th for v in vals),'%d 项'%len(vals))
# 填充签名：每项前一字节
sig=sum(1 for v in vals if RAW[P.r2o(v)-1] in (0xCC,0x90,0xC3,0xC2))
ck('T4.pad_sig',sig>0,'%d/%d = %.2f%%'%(sig,len(vals),100.0*sig/len(vals)))
# 段前后邻居
LOG.append('段前 %08x = %s ; 段后 %08x = %s'%(s-4,hex(dw(s-4)) if dw(s-4) is not None else 'None',
    e,hex(dw(e)) if dw(e) is not None else 'None'))
# imm32 引用（全文件字节级）
def bs(t):
    out=[];pat=struct.pack('<I',t)
    for nm in ('.text','.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        q=o0
        while True:
            q=RAW.find(pat,q,o1)
            if q<0: break
            out.append(lo+(q-o0)); q+=1
    return out
b0,b1=len(bs(s)),len(bs(e))
ck('T5.bounds_refs',b0+b1>0,'start=%d end=%d'%(b0,b1))
json.dump({'runs':[[hex(x),hex(y),z] for x,y,z in runs],'seg':[hex(s),hex(e),c],
  'first':hex(vals[0]),'last':hex(vals[-1]),'minstep':min(steps),'maxstep':max(steps),
  'pad_sig':sig,'vals':[hex(v) for v in vals]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m88.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG); open('/home/t628/projects/ra2-campaign-forge/_r209/m88.out','w').write(t); print(t)
