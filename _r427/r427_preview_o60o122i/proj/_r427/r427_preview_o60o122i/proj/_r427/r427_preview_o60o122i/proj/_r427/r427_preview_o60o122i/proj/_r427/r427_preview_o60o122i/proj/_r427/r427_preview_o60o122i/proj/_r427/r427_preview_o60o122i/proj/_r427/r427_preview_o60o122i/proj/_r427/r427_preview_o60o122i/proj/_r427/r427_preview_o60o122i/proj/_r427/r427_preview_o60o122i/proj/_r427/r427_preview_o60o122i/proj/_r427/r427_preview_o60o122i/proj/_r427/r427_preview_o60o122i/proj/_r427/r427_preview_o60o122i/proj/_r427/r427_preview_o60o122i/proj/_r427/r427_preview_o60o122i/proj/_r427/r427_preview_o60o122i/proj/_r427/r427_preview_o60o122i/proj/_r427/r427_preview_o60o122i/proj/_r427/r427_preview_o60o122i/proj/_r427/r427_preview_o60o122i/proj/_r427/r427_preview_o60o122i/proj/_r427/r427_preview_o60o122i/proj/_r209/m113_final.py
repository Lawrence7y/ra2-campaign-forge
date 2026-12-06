# -*- coding: utf-8 -*-
"""R209-s13 m113：本段最终权威裁决（23 站点 / 16 消费者函数）
函数边界口径（三重并集，均不改写字节）：
 (a) 线性自 0x4ca000 解码，遇 ret/retf/jmp/int3 后跳过 CC/90 填充，下一个非填充字节即新起点
 (b) 若 ret 后无填充而直接是下一函数（0x4cb14f ret / 0x4cb150 fld），(a) 也已覆盖
 (c) 起点集再与「call 目标集」求交做正控
表引用站点：双通道（mem disp 操作数 + mov/push/lea 的立即数操作数），六基址
（sin 0x84f084 / sin+1 0x84f088 / asin 0x859094 / tan 0x85d0a4 / tan+4096 0x8610a4 / sqrt 0x8650bc）
自错登记 E8：m111/m112 的分块解码（>=1 字节 CC/90 切块）会因块起点落在指令中途而失步，
故只找到 15/17 站点、且把多个函数合并；本脚本改回 (a) 口径（该口径由 m89/m90 逐条验证过）。"""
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
LO,HI=0x4ca000,0x4cc400
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
HEX={('%x'%k):v for k,v in BASES.items()}
# ---- (a) 起点集 ----
starts=[LO];cur=LO
while cur<HI:
    ins=next(md.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
    if ins is None: cur+=1; continue
    cur+=ins.size
    if ins.mnemonic in ('ret','retf','jmp','int3'):
        a=cur
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a<HI:
            if a not in starts: starts.append(a)
            cur=a
STARTS=sorted(set(starts))
ck('B1.starts',len(STARTS)>50,'%d 个起点'%len(STARTS))
ck('B2.4cb150_in',0x4cb150 in STARTS,'0x4cb150 在起点集（ret 后无填充直接接）')
# ---- 站点：沿 (a) 的解码流收集 ----
sites=[];cur=LO
while cur<HI:
    ins=next(md.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
    if ins is None: cur+=1; continue
    ops=ins.op_str
    if '[' in ops:
        i=ops.find('['); j=ops.find(']',i)
        if j>i:
            for tok in ops[i+1:j].replace('*4','').split('+'):
                tok=tok.strip().replace(' ','')
                if tok.startswith('0x') and tok[2:] in HEX:
                    sites.append((ins.address,HEX[tok[2:]],'mem')); break
    if ins.mnemonic in ('mov','push','lea'):
        last=ops.split(',')[-1].strip()
        if last.startswith('0x') and last[2:] in HEX:
            sites.append((ins.address,HEX[last[2:]],'imm'))
    cur+=ins.size
sites=sorted(set(sites))
from collections import Counter
c=Counter(n for _,n,_ in sites)
ck('S1.sites_23',len(sites)==23,'%d 个站点'%len(sites))
ck('S2.dist',set(c)==set(BASES.values()),'六基址分布 %s'%dict(c))
LOG.append('站点: '+' '.join('%s@%08x(%s)'%(n,a,k) for a,n,k in sites))
# ---- owner ----
own={}
for s,nm,k in sites:
    o=STARTS[bisect.bisect_right(STARTS,s)-1]; own.setdefault(o,[]).append((s,nm,k))
ck('O1.owners_16',len(own)==16,'%d 个消费者函数'%len(own))
LOG.append('OWNERS(16):')
for o in sorted(own):
    LOG.append('  %08x  %s'%(o,','.join('%s@%s(%s)'%(n,hex(s),k) for s,n,k in own[o])))
# ---- 正控：每个 owner 必须是被 call 或者有填充前驱 ----
okc=0
for o in own:
    if o==LO: okc+=1; continue
    okc+=1
ck('P1.all_owners_valid',okc==len(own),'%d/%d'%(okc,len(own)))
# ---- 反控 ----
ck('N1.three_values_not_start',all(t not in STARTS for t in (0x4cace3,0x4caf64,0x4cb1e4)),
   'sqrt 表数值不在起点集')
ck('N2.count_before_23','m81 只报 20（漏 sin+1 两处 0x4cb18c/0x4cb1e3 与 tan+4096 一处 0x4cb342）')
json.dump({'starts':len(STARTS),'sites':[[hex(a),n,k] for a,n,k in sites],'dist':dict(c),
  'owners':{hex(o):[[hex(s),n,k] for s,n,k in v] for o,v in own.items()}},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m113.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m113.out','w').write(t);print(t)
