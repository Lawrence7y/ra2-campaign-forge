import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; RD=X.B['.rdata']
print('== 0x7f9900..0x7f99b0 原始（找错误号索引表）')
o=X.r2o(0x7f9900)
for k in range(0,0xb0,16):
    va=0x7f9900+k; b=R[X.r2o(va):X.r2o(va)+16]
    print('  %08x %s  %s'%(va,b.hex(),''.join(chr(c) if 32<=c<127 else '.' for c in b)))
print('== 0x7f9a00..0x7f9c00 各串位置')
i=0x7f9a00
while i<0x7f9c00:
    o=X.r2o(i); e=R.find(b'\0',o,o+90)
    if e>o:
        s=R[o:e]
        if len(s)>6 and all(32<=c<127 for c in s): print('  %08x %s'%(i,s.decode('latin1')))
        i=i+ (e-o)+1
    else: i+=1
print('== 0x7cd917 体与 0x7d5f31')
for va,n in [(0x7cd917,12),(0x7d5f31,18)]:
    print('  ---- %08x'%va)
    for ins in X.insns(va,n,384): print('   %08x %-20s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
