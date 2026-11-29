import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def hx(va,n): 
    o=X.r2o(va); return 'None' if o is None else R[o:o+n].hex()
print('== 0x6be1a8..0x6be1d0 填充验边')
print('  ',hx(0x6be1a8,0x30))
print('  0x6be1c0 前 16 B:',hx(0x6be1b0,0x20))
print('== 0x6bed40 一带（0x6be1c0 的调用者上下文）')
for i in X.insns(0x6bed30,12,384): print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0x7cbdaf 上游 0x7cd8b4 上下文（入口体内）')
for i in X.insns(0x7cd8a0,14,384): print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== T2[2] 0x87bf50 记录 0/1/19 全 32 B')
for k in (0,1,19):
    va=0x87bf50+0x20*k
    print('  rec[%d] %08x %s'%(k,va,hx(va,0x20)))
print('== 0x87c958 5 项步长 0x30 全 48 B')
for k in range(5):
    va=0x87c958+0x30*k; print('  %08x %s'%(va,hx(va,0x30)))
print('== T2[1] 邻域 0x7c9700..0x7c97a0（同族 _mtinit/_mtterm 证据）')
for i in X.insns(0x7c9700,40,600): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
