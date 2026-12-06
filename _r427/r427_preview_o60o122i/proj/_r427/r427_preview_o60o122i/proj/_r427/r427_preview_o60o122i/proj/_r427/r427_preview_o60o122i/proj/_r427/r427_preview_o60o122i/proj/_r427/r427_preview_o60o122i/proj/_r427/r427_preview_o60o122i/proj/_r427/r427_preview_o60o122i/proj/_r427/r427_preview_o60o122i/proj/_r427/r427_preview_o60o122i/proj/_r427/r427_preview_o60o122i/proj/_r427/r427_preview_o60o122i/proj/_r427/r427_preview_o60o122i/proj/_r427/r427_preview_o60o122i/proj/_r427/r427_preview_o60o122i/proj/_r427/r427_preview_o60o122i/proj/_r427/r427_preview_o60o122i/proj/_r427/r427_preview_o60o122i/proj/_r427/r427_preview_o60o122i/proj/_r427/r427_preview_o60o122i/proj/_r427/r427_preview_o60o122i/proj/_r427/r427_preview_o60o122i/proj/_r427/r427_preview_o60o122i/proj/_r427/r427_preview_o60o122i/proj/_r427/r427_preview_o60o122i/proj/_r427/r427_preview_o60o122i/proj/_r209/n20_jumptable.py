# -*- coding: utf-8 -*-
"""0x872250 邻域 .data 跳转表刻画（单遍扫描版：先把 .text 全 imm32 求值域合并，避免 O(N*4MB)）"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
def istext(v): return v is not None and TLO<=v<THI
def grow(a):
    lo=hi=a
    while istext(P.dw(lo-4)) and lo-4>=P.B['.data']['lo']: lo-=4
    while istext(P.dw(hi+4)) and hi+4<P.B['.data']['hi_file']: hi+=4
    return lo,hi
lo,hi=grow(0x872278)
ent=[P.dw(a) for a in range(lo,hi+1,4)]
def lin(va,lim=2000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
# 单遍：把 .text 每 4 字节窗口的 dword 收成集合（一次 4MB 遍历）
buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
wins={}
for i in range(0,len(buf)-3):
    pass
# 改为：只找「值落在本表 [lo,hi] 内」的 dword，单遍结构化解包
from collections import defaultdict
refs=defaultdict(list)
n=len(buf)
for i in range(0,n-3):
    v=struct.unpack_from('<I',buf,i)[0]
    if lo<=v<=hi and (v-lo)%4==0:
        refs[v].append(TLO+i)
R={'table_lo':'0x%06x'%lo,'table_hi':'0x%06x'%hi,'n_entries':len(ent),
   'first':'0x%06x'%ent[0],'last':'0x%06x'%ent[-1],
   'monotonic':all(b>a for a,b in zip(ent,ent[1:])),
   'deltas':sorted(set(b-a for a,b in zip(ent,ent[1:]))),
   'hosts_index':{},'entries':[],'refs':{}}
for h in (0x67bb10,0x67b8f0,0x67b720):
    R['hosts_index']['0x%06x'%h]=ent.index(h) if h in ent else None
for k,v in enumerate(ent):
    I=lin(v)
    R['entries'].append({'i':k,'fn':'0x%06x'%v,'lin_n':len(I),
        'span':I[-1].address+I[-1].size-v if I else 0,
        'ret':[x.op_str for x in I if x.mnemonic in('ret','retn')]})
R['lin_n_set']=sorted(set(e['lin_n'] for e in R['entries']))
R['span_set']=sorted(set(e['span'] for e in R['entries']))
R['neg_before']='0x%08x'%P.dw(lo-4); R['neg_after']='0x%08x'%P.dw(hi+4)
R['neg_before_text']=istext(P.dw(lo-4)); R['neg_after_text']=istext(P.dw(hi+4))
for a in range(lo,hi+1,4):
    R['refs']['0x%06x'%a]=['0x%06x'%x for x in refs.get(a,[])][:6]
R['n_ref_sites']=sum(len(v) for v in refs.values())
R['ref_sites']=sorted('0x%06x'%x for v in refs.values() for x in v)[:20]
json.dump(R,open('_r209/n20_jumptable.json','w'),indent=1)
print(json.dumps({k:v for k,v in R.items() if k not in('entries','refs')},indent=1))
print('first5',[(e['i'],e['fn'],e['lin_n'],e['span']) for e in R['entries'][:5]])
print('last5',[(e['i'],e['fn'],e['lin_n'],e['span']) for e in R['entries'][-5:]])
