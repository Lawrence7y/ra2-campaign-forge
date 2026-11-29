import sys,re,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x6be0cb 的宿主起点（向前找 5+ NOP 围栏）')
o=X.r2o(0x6be0cb); found=None
for back in range(0,6000):
    p=o-back
    if R[p:p+5]==b'\x90'*5 and R[p-1]!=0x90:
        q=p
        while R[q]==0x90: q+=1
        found=0x6be0cb-back+(q-p); print('  候选 VA=0x%08x (back=0x%x)'%(found,back)); break
if found:
    print('  起点 12 B:',R[X.r2o(found):X.r2o(found)+12].hex())
    print('== 起点起 24 条')
    for i in X.insns(found,24,512): print('   %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0x6be14e 前 0x40 B')
print('  ',R[X.r2o(0x6be110):X.r2o(0x6be110)+0x60].hex())
