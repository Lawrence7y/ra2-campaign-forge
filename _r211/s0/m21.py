import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
n=(0x87cc38-0x87cba8)//8
print('== _amsg 错误表 0x87cba8, %d 项 =='%n)
T={}
for k in range(n):
    va=0x87cba8+8*k; num,ptr=struct.unpack_from('<II',R,X.r2o(va))
    o=X.r2o(ptr); e=R.find(b'\0',o,o+120); s=R[o:e].decode('latin1')
    T[num]=s
    print('  [%2d] %4d 0x%08x %s'%(k,num,ptr,s[:70].replace('\n','\\n')))
print('== 断言：0x18(24) -> R6024, 0x1a(26) -> R6026')
print('  24 ->',T.get(24)); print('  26 ->',T.get(26)); print('  25 ->',T.get(25))
print('== 0x7c9430 二参封装（calloc 形态）')
for ins in X.insns(0x7c9430,6,96): print('   %08x %-20s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
print('== 0x7c9442 参数比较 -0x20 / 0x7c946e')
for ins in X.insns(0x7c9442,10,160): print('   %08x %-20s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
