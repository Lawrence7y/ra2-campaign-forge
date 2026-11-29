import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def dump(va,n,mx=512):
    print('---- %08x'%va)
    for i in X.insns(va,n,mx): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x7cb3ad,20,256)   # T2[2] 尾部第二循环
print('== 0x87bfc0 / 0x87bfe0 附近记录')
for va in (0x87bfb0,0x87bfc0,0x87bfd0,0x87bfe0,0x87bff0,0x87c000): print('  %08x %s'%(va,R[X.r2o(va):X.r2o(va)+0x20].hex()))
print('== 0x7cb3e5 后 8 B')
print('  ',R[X.r2o(0x7cb3e5):X.r2o(0x7cb3e5)+16].hex())
print('== 0x7d9fac 前 16 B 与 0x7d9f66 前 8 B（验边界）')
print('  0x7d9f70:',R[X.r2o(0x7d9f70):X.r2o(0x7d9f70)+0x40].hex())
print('  0x7d9f60:',R[X.r2o(0x7d9f60):X.r2o(0x7d9f60)+0x20].hex())
