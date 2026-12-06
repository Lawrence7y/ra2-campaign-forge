# -*- coding: utf-8 -*-
"""R209-s13 m96：0x812000 注册表的调用期归属（回答上段未取得项①前半）
用 m95 定位到唯一的注册调用点 0x7cbdd3/0x7cbdc4，其宿主函数起点用填充段口径给出；
再全 .text 扫谁 call 该宿主（一层）+ 该宿主是否被 vtable 槽引用（=> 是否虚函数）。"""
import sys,struct,json,bisect,re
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
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
LO,HI=0x7cb000,0x7cc400
# 填充段
runs=[];a=LO
while a<HI:
    if RAW[P.r2o(a)] in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
RS={s for s,_ in runs}
owner=None
cands=[LO]+[e for s,e in runs]
i=bisect.bisect_right(sorted(cands),0x7cbdba)-1
owner=sorted(cands)[i]
LOG.append('注册调用点 0x7cbdba 所属函数起点 = %08x（区段 0x7cb000..0x7cc400 内 填充段 %d 条）'%(owner,len(runs)))
ck('O1.owner_found',owner<=0x7cbdba,'%08x <= 0x7cbdba'%owner)
ck('O2.owner_neq_caller',owner!=0x7cbdba,'起点与调用点不同')
# 该宿主是否被 vtable 槽引用
def dref(t):
    out=[];pat=struct.pack('<I',t)
    for nm in ('.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1;q=o0
        while True:
            q=RAW.find(pat,q,o1)
            if q<0: break
            out.append(lo+(q-o0)); q+=1
    return out
dr=dref(owner)
ck('O3.not_in_vtable',len(dr)==0,'宿主 0x%08x 在 .rdata/.data 的 dword 引用 %d 处'%(owner,len(dr)))
# 谁 call 宿主 / 谁 imm32 取它的址
callers=[];loaders=[]
CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
        if m and int(m.group(1),16)==owner:
            if ins[2]=='call': callers.append(ins[0])
            elif ins[2] in ('mov','push','lea'): loaders.append((ins[0],ins[2]))
    va=end
ck('O4.callers',len(callers)>0 or len(loaders)>0,'call=%s load=%s'%([hex(x) for x in callers],[(hex(a),m) for a,m in loaders]))
json.dump({'owner':hex(owner),'padruns':len(runs),'dref':[hex(x) for x in dr],
  'callers':[hex(x) for x in callers],'loaders':[(hex(a),m) for a,m in loaders]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m96.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m96.out','w').write(t);print(t)
