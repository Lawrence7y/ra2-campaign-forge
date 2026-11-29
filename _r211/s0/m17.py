import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
for s in (b'not enough space',b'environ',b'stdio initialization',b'R600',b'argv',b'onexit'):
    i=R.find(s); print('%-22s first=%s'%(s.decode(),hex(i) if i>=0 else 'None'))
# 所有 'not enough' 出现
i=R.find(b'not enough'); n=0
while i>=0 and n<12:
    e=R.find(b'\0',i); va=None
    for sec in X.SECS:
        if sec['rawptr']<=i<sec['rawptr']+sec['rawsize']: va=sec['lo']+(i-sec['rawptr'])
    print('   %08x %s'%(va,R[i:e].decode('latin1')[:80])); n+=1; i=R.find(b'not enough',i+1)
# 0x6bd83c 所属函数起点
o=X.r2o(0x6bd83c); found=None
for back in range(0,4000):
    p=o-back
    if R[p:p+5]==b'\x90'*5 and R[p-1]!=0x90:
        q=p
        while R[q]==0x90: q+=1
        found=q; print('围栏后起点 VA=0x%08x (back=0x%x)'%(0x6bd83c-back+(q-p),back)); break
print('== 0x6bd839 前 24 B:',R[X.r2o(0x6bd839)-24:X.r2o(0x6bd839)+8].hex())
