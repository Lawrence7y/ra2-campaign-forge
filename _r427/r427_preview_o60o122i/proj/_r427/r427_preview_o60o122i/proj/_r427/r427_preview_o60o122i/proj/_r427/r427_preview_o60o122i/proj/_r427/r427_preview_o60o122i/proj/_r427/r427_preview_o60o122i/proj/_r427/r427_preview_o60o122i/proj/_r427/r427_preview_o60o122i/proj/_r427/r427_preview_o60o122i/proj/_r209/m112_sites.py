# -*- coding: utf-8 -*-
"""R209-s13 m112：表引用站点的权威口径（双通道：内存 disp 操作数 + 立即数操作数）
订正自错 E8：m111 只收「[..disp..]」形式，漏掉 mov ecx,0x859094 / mov esi,0x84f084
              这类把基址装进寄存器的立即数站点（asin 表的 6 处全是这一形式）。
口径：分块解码（>=1 字节 CC/90 切块，规避 disasm_lite 全段失步），
      对每条指令取「唯一操作数等于六个基址之一」的站点。"""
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
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
HEX={('%x'%k):v for k,v in BASES.items()}
def hit(ins):
    addr,size,mn,ops=ins
    if '[' in ops:
        i=ops.find('['); j=ops.find(']',i)
        if j>i:
            for tok in ops[i+1:j].replace('*4','').split('+'):
                tok=tok.strip().replace(' ','')
                if tok.startswith('0x') and tok[2:] in HEX: return (addr,HEX[tok[2:]],'mem')
    if mn in ('mov','push','lea'):
        last=ops.split(',')[-1].strip()
        if last.startswith('0x') and last[2:] in HEX: return (addr,HEX[last[2:]],'imm')
    return None
blocks=[];a=tl
while a<th:
    if RAW[P.r2o(a)] in (0xCC,0x90): a+=1; continue
    s=a
    while a<th and RAW[P.r2o(a)] not in (0xCC,0x90): a+=1
    blocks.append((s,a))
callt=set(); sites=[]; nins=0
for s,e in blocks:
    for ins in md.disasm_lite(RAW[P.r2o(s):P.r2o(e-1)+1],s):
        nins+=1
        if ins[2]=='call' and ins[3].startswith('0x') and ',' not in ins[3] and ':' not in ins[3]:
            try: t=int(ins[3],16)
            except ValueError: t=0
            if tl<=t<th: callt.add(t)
        h=hit(ins)
        if h: sites.append(h)
sites=sorted(set(sites))
ck('N1.nins',nins>1300000,'分块解码 %d 条 / %d 块'%(nins,len(blocks)))
ck('N2.callt',len(callt)>10000,'%d 个 call 目标'%len(callt))
from collections import Counter
c=Counter(n for _,n,_ in sites); kind=Counter(k for *_,k in sites)
ck('S1.sites_23',len(sites)==23,'%d 个站点（m81 字节级 20 + 3 处偏移基址）'%len(sites))
ck('S2.four_tables',set(c)==set(BASES.values()),'分布 %s'%dict(c))
ck('S3.asin_all_imm',all(k=='imm' for _,n,k in sites if n=='asin'),'asin 6 处全为立即数装寄存器形式')
LOG.append('站点: %s'%' '.join('%s@%08x(%s)'%(n,a,k) for a,n,k in sites))
# 干净槽值
slot=set();polluted=0
for nm in ('.rdata','.data'):
    lo,hi=P.B[nm]['lo'],P.B[nm]['hi_file']; a=lo
    while a+4<=hi:
        v=P.dw(a)
        if v is not None and tl<=v<th:
            if in_table(a): polluted+=1
            else: slot.add(v)
        a+=4
ENT=sorted(callt|slot)
ck('E1.ent',len(ENT)<60000,'入口 %d（call %d ∪ 干净槽 %d；排除表内 %d）'%(len(ENT),len(callt),len(slot),polluted))
own={}
for s,nm,k in sites:
    o=ENT[bisect.bisect_right(ENT,s)-1]; own.setdefault(o,[]).append((s,nm,k))
ck('O1.owners_15',len(own)==15,'%d 个 owner 函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(own):
    LOG.append('  %08x  %s'%(o,','.join('%s@%s(%s)'%(n,hex(s),k) for s,n,k in own[o])))
ck('N3.4cb150_entry',0x4cb150 in callt,'0x4cb150 是 call 目标')
ck('N4.not_entry',all(t not in callt and t not in slot for t in (0x4cace3,0x4caf64,0x4cb1e4)),'三数值非入口')
json.dump({'nins':nins,'blocks':len(blocks),'callt':len(callt),'slot':len(slot),'ent':len(ENT),
  'sites':[[hex(a),n,k] for a,n,k in sites],'dist':dict(c),'kind':dict(kind),
  'owners':{hex(o):[[hex(s),n,k] for s,n,k in v] for o,v in own.items()}},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m112.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m112.out','w').write(t);print(t)
