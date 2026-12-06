# -*- coding: utf-8 -*-
"""R212: 0x87c958 表逐项 4 个 (lo,hi) 字节区间 + 0x87c950 标志位，判定 lead/trail 语义"""
import sys,struct
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW
def d32(v): return struct.unpack_from('<I',R,X.r2o(v))[0]
print('flags 0x87c950 =',R[X.r2o(0x87c950):X.r2o(0x87c954)].hex())
flags=list(R[X.r2o(0x87c950):X.r2o(0x87c954)])
cps=[d32(0x87c958+0x30*k) for k in range(5)]
print('CPs:',[hex(c) for c in cps],'=',cps)
for k in range(5):
    b=0x87c958+0x30*k
    rngb=R[X.r2o(b+0x10):X.r2o(b+0x18)]
    pairs=[(rngb[2*j],rngb[2*j+1]) for j in range(4)]
    print('E%d cp=%d(0x%x) +0x10 bytes=%s ranges=%s'%(k,cps[k],cps[k],rngb.hex(),[(hex(lo),hex(hi)) for lo,hi in pairs]))
    print('   +0x00..0x0f=%s  +0x18..0x2f=%s'%(R[X.r2o(b):X.r2o(b+0x10)].hex(),R[X.r2o(b+0x18):X.r2o(b+0x30)].hex()))
# 语义检验：lead 区间 (flag 1,2) 与 trail 区间 (flag 4,8) 是否满足 lo<=hi 且互不混淆
import itertools
ok=True
for k in range(5):
    b=0x87c958+0x30*k; rngb=R[X.r2o(b+0x10):X.r2o(b+0x18)]
    pairs=[(rngb[2*j],rngb[2*j+1]) for j in range(4)]
    for j,(lo,hi) in enumerate(pairs):
        if lo>hi: ok=False; print(' E%d range%d lo>hi'%(k,j))
print('all ranges lo<=hi:',ok)
# 与 GetCPInfo 的 MaxCharSize / LeadByte 无关，静态不可交叉；改为口径声明
print('每项 0x30 = 0x10 头 + 8B 四区间 + 0x18 尾；尾段全零项数:',sum(1 for k in range(5) if R[X.r2o(0x87c958+0x30*k+0x18):X.r2o(0x87c958+0x30*k+0x30)].count(b'\0')==0x18))
