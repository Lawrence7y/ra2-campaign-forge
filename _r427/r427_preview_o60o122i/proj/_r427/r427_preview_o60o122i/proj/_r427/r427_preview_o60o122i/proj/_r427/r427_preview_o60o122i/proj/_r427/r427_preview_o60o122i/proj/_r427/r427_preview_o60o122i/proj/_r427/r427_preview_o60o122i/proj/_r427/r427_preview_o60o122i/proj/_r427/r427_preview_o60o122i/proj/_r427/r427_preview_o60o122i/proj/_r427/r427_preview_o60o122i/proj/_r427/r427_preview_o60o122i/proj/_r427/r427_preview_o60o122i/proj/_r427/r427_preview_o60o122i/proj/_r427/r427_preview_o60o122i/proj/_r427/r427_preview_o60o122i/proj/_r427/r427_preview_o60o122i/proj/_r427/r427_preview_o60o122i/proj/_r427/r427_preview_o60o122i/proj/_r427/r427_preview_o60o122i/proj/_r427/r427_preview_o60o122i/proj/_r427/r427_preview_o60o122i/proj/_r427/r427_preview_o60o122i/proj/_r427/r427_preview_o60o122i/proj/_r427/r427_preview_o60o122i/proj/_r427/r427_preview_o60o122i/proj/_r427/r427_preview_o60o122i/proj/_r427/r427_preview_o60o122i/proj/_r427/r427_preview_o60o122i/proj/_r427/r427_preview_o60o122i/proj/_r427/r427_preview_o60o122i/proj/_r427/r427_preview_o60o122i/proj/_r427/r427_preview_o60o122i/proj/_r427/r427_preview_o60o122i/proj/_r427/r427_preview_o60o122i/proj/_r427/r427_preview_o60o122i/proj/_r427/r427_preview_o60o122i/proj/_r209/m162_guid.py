# -*- coding: utf-8 -*-
"""R209-s16 m162：GUID 0x7e9b40 的消费者普查 + 0x414290 多 ret 定界"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
T=P.B['.text']; RD=P.B['.rdata']
# 1) GUID 字节
g=RAW[P.r2o(0x7e9b40):P.r2o(0x7e9b40)+16]
d1=struct.unpack_from('<I',g,0)[0]; d2=struct.unpack_from('<H',g,4)[0]; d3=struct.unpack_from('<H',g,6)[0]
print('GUID @0x7e9b40 = {%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,g[8:10].hex().upper(),g[10:16].hex().upper()))
# 2) .text 中 imm32 形态引用（b8-bf / 68 / c7 前缀附近整体：直接搜 4 字节小端）
pat=struct.pack('<I',0x7e9b40)
sites=[]
lo=T['rawptr']; hi=T['rawptr']+T['rawsize']
i=RAW.find(pat,lo,hi)
while i>=0:
    sites.append(T['lo']+(i-lo)); i=RAW.find(pat,i+1,hi)
print('raw little-endian occurrences in .text:',len(sites),[hex(x) for x in sites])
# 3) 每个站点前后 8 字节判断是否对齐 imm32 且前置操作码
for s in sites:
    o=P.r2o(s)
    print('  site %08x  prev6=%s  next4=%s'%(s,RAW[o-6:o].hex(),RAW[o+4:o+8].hex()))
# 4) .data 内的引用
D=P.B['.data']; pat2=pat
dl=D['rawptr']; dh=D['rawptr']+D['rawsize']
i=RAW.find(pat2,dl,dh); ds=[]
while i>=0:
    ds.append(D['lo']+(i-dl)); i=RAW.find(pat2,i+1,dh)
print('.data occurrences:',len(ds),[hex(x) for x in ds][:20])
