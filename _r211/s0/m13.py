import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
# 0x6bed48 所在函数的起点：向前找 0x90 填充围栏
o=X.r2o(0x6bed48)
for back in range(0,3000):
    p=o-back
    if R[p:p+6]==b'\x90'*6 and R[p-1]!=0x90:
        q=p
        while R[q]==0x90: q+=1
        cand=q
        print('围栏后起点候选 off=0x%x VA=0x%08x'%(cand,0x6bed48-back+(cand-p)))
        break
print('0x6bed4f 后 24 B:',R[X.r2o(0x6bed4f):X.r2o(0x6bed4f)+24].hex())
print('== 0x6becf0..0x6bed50')
for i in X.insns(0x6becf0,30,512): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
