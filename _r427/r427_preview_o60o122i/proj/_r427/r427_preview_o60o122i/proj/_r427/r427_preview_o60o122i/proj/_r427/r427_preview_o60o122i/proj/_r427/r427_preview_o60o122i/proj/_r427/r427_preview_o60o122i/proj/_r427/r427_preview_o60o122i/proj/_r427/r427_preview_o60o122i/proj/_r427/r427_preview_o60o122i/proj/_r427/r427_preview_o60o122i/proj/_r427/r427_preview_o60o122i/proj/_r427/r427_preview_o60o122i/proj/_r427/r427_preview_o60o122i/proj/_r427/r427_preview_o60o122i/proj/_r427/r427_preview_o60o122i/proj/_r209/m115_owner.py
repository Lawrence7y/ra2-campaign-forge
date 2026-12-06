# -*- coding: utf-8 -*-
"""R209-s13 m115：23 站点 -> 消费者函数 的最终归属（用 ENT = call 目标 ∪ 干净槽值 作真入口集）
自错 E9：m114 的「被前序块 jcc 命中即合并」只看了从该块开始的指令，
漏掉「跳转指令位于上一块末尾之前」的情形（0x4cac4f je 0x4cac5a 在 0x4cac5a 之前 11 字节，
而 0x4cac5a 自己就是被误当块首的地址）⇒ 合并方向反了。本脚本改用 ENT 口径。"""
import sys,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; md=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl,th=P.B['.text']['lo'],P.B['.text']['hi_file']
TABLES=[(0x84f084,0x8610a8),(0x8650bc,0x8750bc)]
def in_table(a): return any(lo<=a<hi for lo,hi in TABLES)
# 1) call 目标：自 0x4ca000 起按 (a) 口径解整个 .text 太慢；本段只需本簇 + 已知 call 数
SITES=[(int(a,16),n,k) for a,n,k in json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m113.json'))['sites']]
ck('S1.sites_23',len(SITES)==23,'%d'%len(SITES))
ENT=set()
# 全 .text 的 call 目标：用 disasm_lite 分块但块首取自「上一块末尾对齐」不可靠；
# 这里改用「纯字节 E8 rel32」扫描（不受解码失步影响）
n=0
for i in range(P.r2o(tl),P.r2o(th)-5):
    if RAW[i]==0xE8:
        rel=int.from_bytes(RAW[i+1:i+5],'little',signed=True)
        va=tl+(i-P.r2o(tl))
        t=va+5+rel
        if tl<=t<th: ENT.add(t); n+=1
ck('E1.e8_targets',n>10000,'纯字节 E8 扫描得 %d 个 call 指令 / %d 个目标'%(n,len(ENT)))
# 2) 干净槽值
slot=set();polluted=0
for nm in ('.rdata','.data'):
    lo,hi=P.B[nm]['lo'],P.B[nm]['hi_file']; a=lo
    while a+4<=hi:
        v=P.dw(a)
        if v is not None and tl<=v<th:
            if in_table(a): polluted+=1
            else: slot.add(v)
        a+=4
ck('E2.slot',len(slot)>1000,'干净槽值 %d；排除表内 %d'%(len(slot),polluted))
ALL=sorted(ENT|slot)
ck('E3.ent',len(ALL)<60000,'入口 %d'%len(ALL))
# 3) 归属
own={}
for s,nm,k in SITES:
    o=ALL[bisect.bisect_right(ALL,s)-1]
    own.setdefault(o,[]).append((s,nm,k))
ck('O1.owners',len(own)>=15,'%d 个消费者函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(own):
    LOG.append('  %08x  %s'%(o,','.join('%s@%s(%s)'%(n,hex(s),k) for s,n,k in own[o])))
# 4) 反控：确认 0x4cac5a / 0x4cb193 这类非入口不会出现
ck('N1.no_false_entry',0x4cac5a not in own,'0x4cac5a 未成为 owner（它是 0x4cac40 的 je 目标）')
# 5) 与 m79/m90 的 15 函数名单比对
M90=[0x4cac40,0x4cacb0,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4caf20,0x4cb060,
     0x4cb0e0,0x4cb1a0,0x4cb200,0x4cb260,0x4cb290,0x4cb2c0,0x4cb320]
new=[o for o in own if o not in M90]
lost=[x for x in M90 if x not in own]
ck('O2.diff',True,'m90 的 15 个中 %d 个在本口径未出现: %s ; 本口径新增 %d 个: %s'%(
   len(lost),[hex(x) for x in lost],len(new),[hex(x) for x in new]))
json.dump({'owners':{hex(o):[[hex(s),n,k] for s,n,k in v] for o,v in own.items()},
  'ent':len(ALL),'e8':n},open('/home/t628/projects/ra2-campaign-forge/_r209/m115.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m115.out','w').write(t);print(t)
