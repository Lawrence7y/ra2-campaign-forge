import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x87cba8 表（stride 8, 上界 0x87cc38）条目数 =',(0x87cc38-0x87cba8)//8)
for k in range((0x87cc38-0x87cba8)//8):
    va=0x87cba8+8*k; num,ptr=struct.unpack_from('<II',R,X.r2o(va))
    s=None
    o=X.r2o(ptr)
    if o:
        e=R.find(b'\0',o,o+120); s=R[o:e].decode('latin1') if 0<e-o<120 else '<bin>'
    print('  [%2d] num=%4d (0x%04x) ptr=0x%08x %s'%(k,num,num,ptr,(s or '')[:70]))
print('== 0x87c2a0 目标（_amsg_exit 的 call [0x87c2a0]）')
v=X.dw(0x87c2a0); print('  dw=0x%08x sec=%s'%(v or 0,X.sec_of(v) if v else None))
print('== 0x7d5ef8 体（_amsg 前置）')
for ins in X.insns(0x7d5ef8,16,384): print('   %08x %-20s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
