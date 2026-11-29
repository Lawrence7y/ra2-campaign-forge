import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x7c9770..0x7c97b0（_onexit 区）')
for i in X.insns(0x7c9770,26,512): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0x7d3482 locale 表界')
print('  0x87ca48-0x87c958 =',hex(0x87ca48-0x87c958),' /0x30 =',(0x87ca48-0x87c958)//0x30)
for k in range(5):
    va=0x87c958+0x30*k
    print('   cat[%d] %08x %s'%(k,va,R[X.r2o(va):X.r2o(va)+0x18].hex()))
print('== T2[2] FILE 记录区 20 项确认')
print('  0x87c1d0-0x87bf50 =',hex(0x87c1d0-0x87bf50),'/0x20 =',(0x87c1d0-0x87bf50)//0x20)
print('== 0x7cb33d 分配调用参数序 push 4 / push eax')
for i in X.insns(0x7cb35c,4,64): print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0xb78a80 表指针')
print('  dw(0xb78a80)=',hex(X.dw(0xb78a80) or 0),'sec=',X.sec_of(X.dw(0xb78a80) or 0))
