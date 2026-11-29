import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def hx(va,n=64):
    o=X.r2o(va); 
    if o is None: return 'BSS/None'
    return R[o:o+n].hex()
print('== T2[2] 尾部 0x7cb397..0x7cb3e5')
for i in X.insns(0x7cb397,20,512): print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== .data 0x87bf50..0x87c1d0 首 0x60 B')
for k in range(0,0x60,0x10): print('  %08x %s'%(0x87bf50+k,hx(0x87bf50+k,16)))
print('== 0x87c958..0x87ca48 (步长0x30, 5 项)')
for k in range(5):
    va=0x87c958+0x30*k
    d=[X.dw(va+4*j) for j in range(6)]
    print('  %08x'%va, ' '.join('%08x'%x if x is not None else 'None' for x in d))
print('== 全局站点计数')
for g in (0xb78bc0,0xb78bbc,0xb78bc4,0xb79be0,0xb7856c,0xb78bb8,0x87bf50,0x87c1d0):
    t=struct.pack('<I',g); i=R.find(t); n=0; s=[]
    while i>=0:
        va=None
        for sec in X.SECS:
            if sec['rawptr']<=i<sec['rawptr']+sec['rawsize']: va=sec['lo']+(i-sec['rawptr'])
        s.append(va); n+=1; i=R.find(t,i+1)
    print('  %08x  dword站点=%d  %s'%(g,n,[hex(x) for x in s][:8]))
