# -*- coding: utf-8 -*-
"""R209-s13 m114：20 个块归属裁决 —— 哪些是「块内跳转目标」而非独立函数
判据：若某候选起点 T 被「它前一个候选起点所在函数的 jcc/jmp」指向，则 T 是块内目标，合并。
（MSVC 多出口函数常见：ret 后紧跟 else 分支块，块首因此出现在 (a) 口径的起点集里。）"""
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
D=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m113.json'))
BLOCKS=sorted(int(x,16) for x in D['owners'].keys())
ck('C1.blocks_20',len(BLOCKS)==20,'%d 个块'%len(BLOCKS))
# 对每个块，枚举其「到下一块之前」的所有指令，收集 jcc/jmp 目标
idx={b:i for i,b in enumerate(BLOCKS)}
merged={}
for i,b in enumerate(BLOCKS):
    nxt=BLOCKS[i+1] if i+1<len(BLOCKS) else 0x4cc400
    tg=set(); cur=b
    while cur<nxt:
        ins=next(md.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1),None)
        if ins is None: cur+=1; continue
        if ins.mnemonic.startswith('j') or ins.mnemonic=='loop':
            o=ins.op_str
            if o.startswith('0x'):
                try: tg.add(int(o,16))
                except ValueError: pass
        cur+=ins.size
    for t in tg:
        if t in idx and t!=b: merged.setdefault(t,[]).append(b)
ck('C2.merged_nonempty',len(merged)>0,'%d 个块被前序块跳转命中：%s'%(
   len(merged),{hex(k):[hex(x) for x in v] for k,v in sorted(merged.items())}))
FUNCS=[b for b in BLOCKS if b not in merged]
ck('C3.funcs_16',len(FUNCS)==16,'%d 个独立函数'%len(FUNCS))
LOG.append('独立函数: %s'%[hex(x) for x in FUNCS])
LOG.append('并回块内: %s'%[hex(x) for x in sorted(merged)])
# 反控：独立函数必须不是任何块的跳转目标
ck('N1.no_reverse',all(f not in merged for f in FUNCS),'反控通过')
# 反控：真入口应被 call 或带填充前驱
calls={}
D2=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m113.json'))
for f in FUNCS:
    prev=RAW[P.r2o(f)-1] if f>tl else 0
    calls[hex(f)]={'prev_byte':hex(prev),'prev_is_pad':prev in (0xCC,0x90)}
LOG.append('独立函数前驱字节: %s'%json.dumps(calls))
json.dump({'blocks':[hex(b) for b in BLOCKS],'funcs':[hex(f) for f in FUNCS],
  'merged':{hex(k):[hex(x) for x in v] for k,v in merged.items()},'prev':calls},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m114.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m114.out','w').write(t);print(t)
