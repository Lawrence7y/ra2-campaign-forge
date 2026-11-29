import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x6be151 的宿主：向前找围栏')
o=X.r2o(0x6be151); found=None
for back in range(0,4000):
    p=o-back
    if R[p:p+5]==b'\x90'*5 and R[p-1]!=0x90:
        q=p
        while R[q]==0x90: q+=1
        found=0x6be151-back+(q-p); print('围栏后起点 VA=0x%08x (back=0x%x)'%(found,back)); break
print('== 0x6be100..0x6be1a8 全解')
for i in X.insns(0x6be100,50,512): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
