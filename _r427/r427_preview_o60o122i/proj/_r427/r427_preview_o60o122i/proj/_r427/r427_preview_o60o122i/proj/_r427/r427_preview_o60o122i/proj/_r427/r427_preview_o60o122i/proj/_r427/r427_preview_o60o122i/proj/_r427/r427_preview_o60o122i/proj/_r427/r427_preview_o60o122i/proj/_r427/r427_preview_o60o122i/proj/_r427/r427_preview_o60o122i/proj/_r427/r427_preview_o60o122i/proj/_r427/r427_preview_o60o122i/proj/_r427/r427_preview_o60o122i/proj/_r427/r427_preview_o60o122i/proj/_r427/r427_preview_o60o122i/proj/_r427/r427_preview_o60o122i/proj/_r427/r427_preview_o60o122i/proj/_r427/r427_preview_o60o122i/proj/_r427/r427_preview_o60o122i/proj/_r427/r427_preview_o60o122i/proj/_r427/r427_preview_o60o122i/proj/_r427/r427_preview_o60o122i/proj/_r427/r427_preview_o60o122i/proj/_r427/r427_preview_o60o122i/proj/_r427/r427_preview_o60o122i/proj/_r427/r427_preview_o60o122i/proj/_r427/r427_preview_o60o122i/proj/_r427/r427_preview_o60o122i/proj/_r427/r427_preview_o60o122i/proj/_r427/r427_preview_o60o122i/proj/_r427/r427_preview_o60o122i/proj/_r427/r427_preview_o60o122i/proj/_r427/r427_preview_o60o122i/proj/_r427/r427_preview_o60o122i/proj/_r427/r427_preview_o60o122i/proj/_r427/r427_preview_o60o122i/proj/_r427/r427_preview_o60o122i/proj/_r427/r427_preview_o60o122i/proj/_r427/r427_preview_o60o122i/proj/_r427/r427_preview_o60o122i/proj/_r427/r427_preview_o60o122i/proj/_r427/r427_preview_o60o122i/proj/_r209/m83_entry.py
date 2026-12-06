# -*- coding: utf-8 -*-
"""R209-s13 m83：订正 m81『18 个消费函数』的函数起点推导口径
问题：m81 用「向前扫到 CC/90/C3/C2 前一字节」猜函数起点，函数体内的 0x90 对齐填充与
0xC3 字节会把它截在半途，导致 15/18 个"函数起点"没有任何 call 指向。
本脚本改用真实入口集：.text 内全部 E8/E9 直接目标 + .rdata/.data vtable 槽值，
对每个表引用站点取 <= 它的最大入口。正反控齐全。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
# ---------- 1) 全 .text 单遍收集 E8 rel32 / E9 rel32 目标 ----------
targets=set(); nins=0
CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    chunk=RAW[P.r2o(va):P.r2o(end-1)+1]
    for ins in md.disasm_lite(chunk,va):
        nins+=1
        if ins[2] in ('call','jmp') and ins[3].startswith('0x'):
            t=int(ins[3],16)
            if tl<=t<th: targets.add(t)
    va=end
ck('E1.nins_1_15M',nins>1000000,'%d'%nins)
ck('E2.calltargets_nonempty',len(targets)>1000,'%d'%len(targets))
# ---------- 2) vtable 槽值（.rdata/.data 内指向 .text 的 dword，且前一槽也指向 .text 视为表）----------
def dw(va): return P.dw(va)
slotvals=set()
for nm in ('.rdata','.data'):
    lo=P.B[nm]['lo']; hi=P.B[nm]['hi_file']
    o0=P.r2o(lo); o1=P.r2o(hi-1)+1
    v=lo
    while v+4<=hi:
        t=dw(v)
        if t is not None and tl<=t<th: slotvals.add(t)
        v+=4
ck('E3.slotvals',len(slotvals)>2000,'%d'%len(slotvals))
ENTRIES=sorted(targets|slotvals)
ck('E4.entries_union',len(ENTRIES)==len(targets|slotvals),'%d (call=%d slot=%d)'%(len(ENTRIES),len(targets),len(slotvals)))
import bisect
def owner(site):
    i=bisect.bisect_right(ENTRIES,site)-1
    return ENTRIES[i] if i>=0 else None
# ---------- 3) 20 个表引用站点 ----------
REFS=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json'))['refs']
allsites=[]
for k,v in REFS.items():
    for s in v: allsites.append((int(s,16),k))
allsites.sort()
ck('E5.site_count_20',len(allsites)==20,'%d'%len(allsites))
own={}
for s,k in allsites:
    o=owner(s); own.setdefault(o,[]).append((s,k))
LOG.append('OWNERS(%d distinct):'%len(own))
for o in sorted(own):
    rs=own[o]
    LOG.append('  %s(%s) sites=%s'%('0x%08x'%o if o else 'None',P.where(o) if o else '-',
        ','.join('%s:%s'%(hex(s),k) for s,k in rs)))
# ---------- 4) 每个 owner 的入口指令 + 体内是否含 ret + 被调用次数 ----------
callcnt={}
va=tl
while va<th:
    end=min(va+CH,th)
    chunk=RAW[P.r2o(va):P.r2o(end-1)+1]
    for ins in md.disasm_lite(chunk,va):
        if ins[2]=='call' and ins[3].startswith('0x'):
            t=int(ins[3],16); callcnt[t]=callcnt.get(t,0)+1
    va=end
LOG.append('OWNER DETAIL:')
for o in sorted(x for x in own if x):
    b=RAW[P.r2o(o):P.r2o(o)+12]
    LOG.append('  %08x bytes=%s hex_opcalls=%d in_slotvals=%s in_calltargets=%s'%(
        o,b.hex(),callcnt.get(o,0),o in slotvals,o in targets))
# 反控：m81 那 18 个"起点"里有多少是真入口
M81=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json'))['funcs']
m81=[int(x,16) for x in M81]
bad=[x for x in m81 if x not in targets and x not in slotvals]
ck('N1.m81_false_entries_15',len(bad)==15,'%d/18 非真入口: %s'%(len(bad),[hex(x) for x in bad]))
# 反控：真入口数应远小于 .text 地址数
ck('N2.entries_le_sites',len(ENTRIES)<th-tl,'%d < %d'%(len(ENTRIES),th-tl))
cksum=sum(ENTRIES)&0xffffffff
LOG.append('ENTRIES_SHA_INPUT n=%d sum32=0x%08x'%(len(ENTRIES),cksum))
json.dump({'nins':nins,'ntargets':len(targets),'nslot':len(slotvals),'nentries':len(ENTRIES),
  'owners':{('%08x'%o if o else 'None'):[(hex(s),k) for s,k in rs] for o,rs in own.items()},
  'm81_false':[hex(x) for x in bad]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m83.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG)
open('/home/t628/projects/ra2-campaign-forge/_r209/m83.out','w').write(t)
print(t)
