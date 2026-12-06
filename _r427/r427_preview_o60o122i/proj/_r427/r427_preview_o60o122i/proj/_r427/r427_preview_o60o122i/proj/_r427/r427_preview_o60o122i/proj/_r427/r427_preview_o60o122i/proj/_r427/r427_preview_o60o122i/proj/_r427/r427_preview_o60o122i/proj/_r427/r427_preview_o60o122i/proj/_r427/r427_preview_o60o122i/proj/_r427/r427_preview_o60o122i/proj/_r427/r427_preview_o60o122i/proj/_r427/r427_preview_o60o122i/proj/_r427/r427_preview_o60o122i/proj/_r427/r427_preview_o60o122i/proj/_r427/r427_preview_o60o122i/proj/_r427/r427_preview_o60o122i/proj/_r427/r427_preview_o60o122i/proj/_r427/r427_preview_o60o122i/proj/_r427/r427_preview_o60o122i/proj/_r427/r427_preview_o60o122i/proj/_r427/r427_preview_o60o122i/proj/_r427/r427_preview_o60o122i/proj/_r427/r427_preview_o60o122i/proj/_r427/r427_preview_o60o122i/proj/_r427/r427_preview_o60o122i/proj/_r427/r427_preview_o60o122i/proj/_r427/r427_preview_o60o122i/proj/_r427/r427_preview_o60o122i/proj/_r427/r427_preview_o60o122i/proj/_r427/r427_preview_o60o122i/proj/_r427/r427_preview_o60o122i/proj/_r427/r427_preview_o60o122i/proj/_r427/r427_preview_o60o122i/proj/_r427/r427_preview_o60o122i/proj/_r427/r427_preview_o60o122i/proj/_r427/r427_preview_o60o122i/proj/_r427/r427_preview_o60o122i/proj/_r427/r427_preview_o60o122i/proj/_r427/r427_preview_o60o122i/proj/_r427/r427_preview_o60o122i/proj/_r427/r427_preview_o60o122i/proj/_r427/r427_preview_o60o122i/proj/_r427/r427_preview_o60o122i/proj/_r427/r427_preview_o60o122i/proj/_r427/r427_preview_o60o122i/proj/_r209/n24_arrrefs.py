# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
LO,HI=0x86e0d8,0x874cdc
buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
def refs(v):
    out=[];b=struct.pack('<I',v);i=0
    while True:
        i=buf.find(b,i)
        if i<0: break
        out.append(TLO+i);i+=1
    return out
R={'base':['0x%06x'%x for x in refs(LO)],'base_n':len(refs(LO)),
   'end+4':'0x%06x'%P.dw(HI+4),'before':'0x%06x'%P.dw(LO-4),
   'n_entries':(HI-LO)//4+1,'bytes':HI-LO+4,
   'idx0':'0x%06x'%P.dw(LO),'idx4200':'0x%06x'%P.dw(LO+4*4200),
   'idx_last':'0x%06x'%P.dw(HI),
   'section':P.where(LO)}
# 表内是否含 House 三容器构造/赋值算子（反控：不应含 0x512bd0 等）
ent=[P.dw(a) for a in range(LO,HI+1,4)]
S=set(ent)
R['contains']={hex(t):(t in S) for t in (0x512bd0,0x512fa0,0x513370,0x511850,0x5116a0,0x5138f0,0x513190,0x512dc0,0x67b720,0x67bb10,0x67b8f0)}
json.dump(R,open('_r209/n24_arrrefs.json','w'),indent=1)
print(json.dumps(R,indent=1))
