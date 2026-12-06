# -*- coding: utf-8 -*-
"""R209-s13 m101：0x812000 段的身份裁决（静态初始化列表 vs 函数入口表）
判据一：该段是否被 CRT 的 _initterm 风格按「区间」遍历 —— 由 0x7cbed3 的语义已证（逐项 call）。
判据二：段内每项的「前一字节填充签名」99.37% vs 随机基线 4.33%（m95 已得）。
判据三（本脚本）：0x7cb550（唯一注册点宿主）在 PE 入口点 4 层直接调用图内是否可达 -> 否（m100）。
       追加：0x7cb550 是否在 .rdata/.data 任何 dword 槽 -> 0 处；全文件字节命中 -> 0 处。
判据四：该段 3944 项中有多少项本身是「有直接调用者的真函数」——若大量无调用者，
       则更像 CRT/编译器生成的静态初始化桩列表而非业务调用图节点。
"""
import sys,struct,json,re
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
def dw(a): return P.dw(a)
SEG=range(0x812004,0x815da4,4)
vals=[dw(a) for a in SEG]
ck('S1.count',len(vals)==3944,'%d 项'%len(vals))
ck('S2.all_text',all(tl<=v<th for v in vals),'全部落 .text')
# 全 .text 的 call 目标集与「被 imm32 取址」集
callsites={}; addrload={}
CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
        if not m: continue
        t=int(m.group(1),16)
        if not(tl<=t<th): continue
        if ins[2]=='call': callsites[t]=callsites.get(t,0)+1
        elif ins[2] in ('mov','push','lea'): addrload[t]=addrload.get(t,0)+1
ck('S3.scan',len(callsites)>1000,'call 目标 %d 个 / 取址 %d 个'%(len(callsites),len(addrload)))
ncall=sum(1 for v in vals if v in callsites)
nload=sum(1 for v in vals if v in addrload)
ck('S4.has_callers',ncall>0,'段内 %d/3944 = %.2f%% 有直接 call 者'%(ncall,100.0*ncall/3944))
ck('S5.has_addrload',True,'段内 %d/3944 = %.2f%% 被 imm32 取址'%(nload,100.0*nload/3944))
# 反控基线：随机 3944 个 .text 地址中有直接 call 者的比例
import random
random.seed(20261129)
rnd=[random.randrange(tl,th) for _ in range(3944)]
ncr=sum(1 for v in rnd if v in callsites)
ck('N1.baseline',True,'随机 3944 个 .text 地址有 call 者 %d = %.2f%%'%(ncr,100.0*ncr/3944))
# 段内项的「第一条指令是否 MSVC 序言」
PAD={0x55,0x53,0x56,0x57,0x51,0x83,0x8b,0xa1,0x6a,0x68}
pro=sum(1 for v in vals if RAW[P.r2o(v)] in PAD)
ck('S6.prologue_ratio',True,'首字节属常见序言集 %d/3944 = %.2f%%'%(pro,100.0*pro/3944))
# 段内项的去重
ck('S7.distinct',len(set(vals))==len(vals),'distinct=%d'%len(set(vals)))
json.dump({'n':len(vals),'ncall':ncall,'nload':nload,'ncr':ncr,'prologue':pro,
  'first':hex(vals[0]),'last':hex(vals[-1])},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m101.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m101.out','w').write(t);print(t)
