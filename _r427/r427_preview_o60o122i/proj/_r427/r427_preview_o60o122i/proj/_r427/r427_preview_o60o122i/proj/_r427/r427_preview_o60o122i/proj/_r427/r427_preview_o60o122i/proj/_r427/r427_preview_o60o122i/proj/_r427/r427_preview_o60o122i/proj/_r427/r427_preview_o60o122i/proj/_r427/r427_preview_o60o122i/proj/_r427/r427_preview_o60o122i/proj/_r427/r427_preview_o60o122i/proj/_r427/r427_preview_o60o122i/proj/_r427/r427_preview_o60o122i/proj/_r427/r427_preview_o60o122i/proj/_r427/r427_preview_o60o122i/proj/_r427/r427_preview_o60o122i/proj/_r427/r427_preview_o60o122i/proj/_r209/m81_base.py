# -*- coding: utf-8 -*-
"""R209-s13 m81：.data 数学表族的消费者 18 函数归属与调用链（回答上段未取得项②）
一次性输出：18 函数清单 + 每函数所属 .?AV 槽（按 vtable slot 反查）+ 谁调用它们"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
TBL={'sin':0x84f084,'asin':0x859094,'tan':0x85d0a4,'sqrt':0x8650bc}
def bs(t):
    out=[]
    for nm in ('.text','.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        pat=struct.pack('<I',t); s=o0
        while True:
            s=RAW.find(pat,s,o1)
            if s<0: break
            out.append(lo+(s-o0)); s+=1
    return out
# 找所给地址所属函数起点（向前扫到 CC/90/C3/C2 或 int3 padding 之后）
def fstart(va):
    a=va
    lo=P.B['.text']['lo']
    while a>lo:
        if RAW[P.r2o(a)-1] in (0xCC,0x90,0xC3,0xC2): break
        a-=1
    return a
allrefs={}
for k,t in TBL.items():
    allrefs[k]=bs(t)
funcs=set()
for k,v in allrefs.items():
    for va in v: funcs.add(fstart(va))
funcs=sorted(funcs)
LOG.append('TBL refs: '+ ' '.join('%s=%d'%(k,len(v)) for k,v in allrefs.items()))
LOG.append('funcs(%d): %s'%(len(funcs),[hex(x) for x in funcs]))
# 1) 这些函数是否出现在 any vtable slot
vt_slots={}
for fn in funcs:
    hits=[]
    for nm in ('.rdata','.data'):
        lo=P.B[nm]['lo'];hi=P.B[nm]['hi_file'];o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        pat=struct.pack('<I',fn); s=o0
        while True:
            s=RAW.find(pat,s,o1)
            if s<0: break
            hits.append(lo+(s-o0)); s+=1
    vt_slots[fn]=hits
    LOG.append('SLOTREFS %08x -> %d %s'%(fn,len(hits),[hex(x) for x in hits[:8]]))
json.dump({'funcs':[hex(x) for x in funcs],
           'refs':{k:[hex(x) for x in v] for k,v in allrefs.items()},
           'slots':{hex(k):[hex(x) for x in v] for k,v in vt_slots.items()}},open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json','w'),indent=1)
open('/home/t628/projects/ra2-campaign-forge/_r209/m81.out','w').write('\n'.join(LOG))
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))
