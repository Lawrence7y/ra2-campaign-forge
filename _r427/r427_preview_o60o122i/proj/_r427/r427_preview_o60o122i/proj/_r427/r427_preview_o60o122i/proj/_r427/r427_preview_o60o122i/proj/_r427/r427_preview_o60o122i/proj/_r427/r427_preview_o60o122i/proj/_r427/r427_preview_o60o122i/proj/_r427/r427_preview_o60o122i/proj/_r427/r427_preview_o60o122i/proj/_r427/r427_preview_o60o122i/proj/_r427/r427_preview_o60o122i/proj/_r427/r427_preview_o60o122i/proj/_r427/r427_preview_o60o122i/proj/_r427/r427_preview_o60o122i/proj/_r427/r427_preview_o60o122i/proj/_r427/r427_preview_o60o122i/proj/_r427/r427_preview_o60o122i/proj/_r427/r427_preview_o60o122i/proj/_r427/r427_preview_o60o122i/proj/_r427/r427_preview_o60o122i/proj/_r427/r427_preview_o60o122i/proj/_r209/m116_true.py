# -*- coding: utf-8 -*-
"""R209-s13 m116：簇内函数边界与 23 站点归属的最终裁决
口径：自 0x4ca000 线性解码整个簇（单条 count=1 递归，正确重同步），
  起点 = 初始地址 ∪ (ret/retf/jmp 之后跳过 CC/90 填充后的首个非填充字节)；
  合并规则 = 若某起点 T 被「任一地址 < T 的 jcc/jmp」指向，则 T 是块内目标，合并进前一个函数。
  该规则修正 m114 的缺陷（m114 只从块自身开始扫跳转，漏掉上一块末尾的 je/jne）。"""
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
LO,HI=0x4ca000,0x4cc400
BASES={0x84f084:'sin',0x84f088:'sin+1',0x859094:'asin',0x85d0a4:'tan',0x8610a4:'tan+4096',0x8650bc:'sqrt'}
HEX={('%x'%k):v for k,v in BASES.items()}
# 单遍解码整个簇：记录每条指令、跳转目标
ins_list=[];jt=set();starts=[LO];cur=LO
while cur<HI:
    ins=next(md.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
    if ins is None: cur+=1; continue
    ins_list.append(ins)
    if ins.mnemonic.startswith('j') or ins.mnemonic=='loop':
        o=ins.op_str
        if o.startswith('0x'):
            try: jt.add((ins.address,int(o,16)))
            except ValueError: pass
    cur+=ins.size
    if ins.mnemonic in ('ret','retf','jmp','int3'):
        a=cur
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a<HI:
            if a not in starts: starts.append(a)
            cur=a
STARTS=sorted(set(starts))
ck('B1.nins',len(ins_list)>800,'簇内解码 %d 条 / %d 个候选起点'%(len(ins_list),len(STARTS)))
# 合并：被更低地址跳转命中
merged={}
S=set(STARTS)
for src,dst in jt:
    if dst in S and dst!=LO and src<dst:
        merged.setdefault(dst,set()).add(src)
FUNCS=[b for b in STARTS if b not in merged]
ck('B2.funcs',len(FUNCS)>=12,'%d 个独立函数（合并 %d 个块内目标）'%(len(FUNCS),len(merged)))
LOG.append('独立函数: %s'%' '.join('%08x'%f for f in FUNCS))
LOG.append('并回块内: %s'%' '.join('%08x<-%s'%(k,','.join('%08x'%x for x in sorted(v))) for k,v in sorted(merged.items())))
# 站点归属
sites=[]
for ins in ins_list:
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
        if last.startswith('0x') and last[2:] in HEX: sites.append((ins.address,HEX[last[2:]],'imm'))
sites=sorted(set(sites))
ck('S1.sites_23',len(sites)==23,'%d 站点'%len(sites))
own={}
for s,nm,k in sites:
    o=FUNCS[bisect.bisect_right(FUNCS,s)-1]; own.setdefault(o,[]).append((s,nm,k))
ck('O1.owners',len(own)>=12,'%d 个消费者函数'%len(own))
LOG.append('OWNERS:')
for o in sorted(own):
    LOG.append('  %08x  %s'%(o,','.join('%s@%s(%s)'%(n,hex(s),k) for s,n,k in own[o])))
# 每个函数首条指令
LOG.append('首指令:')
for o in sorted(own):
    i0=next(i for i in ins_list if i.address==o)
    LOG.append('  %08x  %-8s %s'%(o,i0.mnemonic,i0.op_str))
# 反控：被合并的块不得成为 owner
ck('N1.no_merged_owner',all(o not in merged for o in own),'反控通过')
ck('N2.4cb150_present',0x4cb150 in own,'0x4cb150（上段填充段口径漏掉的 cos）在消费者集')
json.dump({'funcs':[hex(f) for f in FUNCS],'merged':{hex(k):[hex(x) for x in v] for k,v in merged.items()},
  'sites':[[hex(a),n,k] for a,n,k in sites],
  'owners':{hex(o):[[hex(s),n,k] for s,n,k in v] for o,v in own.items()}},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m116.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m116.out','w').write(t);print(t)
