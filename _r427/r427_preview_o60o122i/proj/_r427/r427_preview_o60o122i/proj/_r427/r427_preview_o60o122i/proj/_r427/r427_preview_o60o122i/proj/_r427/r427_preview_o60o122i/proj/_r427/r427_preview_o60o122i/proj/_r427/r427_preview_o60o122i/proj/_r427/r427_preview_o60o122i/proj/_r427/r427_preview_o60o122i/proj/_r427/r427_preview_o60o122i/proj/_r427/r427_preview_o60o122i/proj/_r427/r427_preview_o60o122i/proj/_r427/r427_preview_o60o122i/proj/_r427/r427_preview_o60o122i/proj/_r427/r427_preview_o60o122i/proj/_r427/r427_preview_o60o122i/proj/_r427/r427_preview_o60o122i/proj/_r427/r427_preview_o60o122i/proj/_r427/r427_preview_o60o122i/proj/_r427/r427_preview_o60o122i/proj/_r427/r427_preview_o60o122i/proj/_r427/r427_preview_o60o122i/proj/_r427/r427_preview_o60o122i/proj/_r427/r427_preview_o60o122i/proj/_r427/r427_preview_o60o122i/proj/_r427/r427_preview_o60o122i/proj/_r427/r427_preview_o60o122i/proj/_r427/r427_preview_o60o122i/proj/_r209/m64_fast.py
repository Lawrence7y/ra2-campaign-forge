# -*- coding: utf-8 -*-
"""R209-s10g: 纯字节 rel32 计数器（比 capstone 全段重同步快百倍）+ 7 槽语义标签"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
def rel32(tgt):
    buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1];n=len(buf);out=[]
    for k in range(n-5):
        if buf[k] in (0xe8,0xe9):
            if TLO+k+5+struct.unpack_from('<i',buf,k+1)[0]==tgt: out.append(TLO+k)
    return out
def imm32(tgt):
    b=struct.pack('<I',tgt);buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1];out=[];i=0
    while True:
        i=buf.find(b,i)
        if i<0: break
        out.append(TLO+i);i+=1
    return out
res={}
for t in (0x7c8b3d,0x7c8e17,0x7c93e8,0x7c9442):
    r=rel32(t);res['rel32_%x'%t]={'n':len(r),'addrs':[hex(x) for x in r]}
for t in (0x7e4db8,0x7e4dd8,0x7eabc8,0x7eabe8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8,0x7ea9c4,0x7ea9e4,0x7eaae8):
    res['imm32_%x'%t]=len(imm32(t))
print(json.dumps(res,ensure_ascii=False,indent=1))
