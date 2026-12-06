# -*- coding: utf-8 -*-
"""R209-s13 m82：18 个数学表消费者函数的调用站点全谱（一次性 disasm_lite 单遍扫描，防 OOM）
只收集目标落在 18 个 watch 集合内的 call/jmp（E8/E9 + FF 间接不在此列）。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
WATCH={int(x,16) for x in json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json'))['funcs']}
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo=P.B['.text']['lo']; hi=P.B['.text']['hi_file']
o0=P.r2o(lo); o1=P.r2o(hi-1)+1
print_time=[]
hits={w:[] for w in WATCH}
nins=0
CH=64*1024
va=lo
while va<hi:
    end=min(va+CH,hi)
    chunk=RAW[P.r2o(va):P.r2o(end-1)+1]
    for ins in md.disasm_lite(chunk,va):
        nins+=1
        if ins[2] in ('call','jmp'):
            op=ins[3]
            if op.startswith('0x'):
                t=int(op,16)
                if t in WATCH: hits[t].append((ins[0],ins[2]))
    va=end
json.dump({'nins':nins,'hits':{hex(k):[(hex(a),c) for a,c in v] for k,v in hits.items()}},
          open('/home/t628/projects/ra2-campaign-forge/_r209/m82.json','w'),indent=1)
print('nins',nins)
import collections
tot=0
for w in sorted(WATCH):
    print('%08x calls=%d %s'%(w,len(hits[w]),[hex(a) for a,c in hits[w][:10]]))
    tot+=len(hits[w])
print('total_direct_callsites',tot)
print('zero_hits:',[hex(w) for w in sorted(WATCH) if not hits[w]])
