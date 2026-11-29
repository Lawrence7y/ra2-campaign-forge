import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
for a in (0x7e15d0,0x7e15d8,0x7e15dc,0x7e1224,0x7e1214,0x7e13ac):
    print('IAT 0x%08x -> %s'%(a,X.iatn(a)))
def dump(va,n,mx=384):
    print('---- %08x'%va)
    for i in X.insns(va,n,mx): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x4f6930,14); dump(0x6bd6b0,12); dump(0x4292e4,12)
print('== 0x7cb33d 体前半细看 0x7cb33d..0x7cb3ad')
dump(0x7cb33d,18,256)
print('== 0x7d386a 相关 0x7d5a60 一带（0xb78bb8 其它站点）')
for va in (0x7d5a60,0x7d5ac0,0x7d5b7c):
    dump(va,8,192)
print('== 0x87bf50 起 20 条 0x20 记录首 dword')
for k in range(20):
    va=0x87bf50+0x20*k
    print('   %08x: %s'%(va,X.RAW[X.r2o(va):X.r2o(va)+16].hex()))
