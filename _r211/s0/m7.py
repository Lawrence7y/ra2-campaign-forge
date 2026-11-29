import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def dump(va,n,mx=512):
    print('---- %08x'%va)
    for i in X.insns(va,n,mx): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
for va,n in [(0x4292c0,14),(0x4f6920,12),(0x6bd690,14),(0x6be130,16),(0x6bec90,20)]:
    dump(va,n)
print('== 0x6bec20 所属函数起点：向后找 4+ 字节 0x90 填充后第一条指令')
o=X.r2o(0x6bec20)
start=None
for back in range(0,4000):
    p=o-back
    if R[p:p+4]==b'\x90\x90\x90\x90' and R[p-1]!=0x90:
        # 候选：填充结束处
        q=p
        while R[q]==0x90: q+=1
        va=0x6bec20-back+(q-p)
        if va<0x6bec20: start=(va,p); break
print('   候选起点 %s'%(hex(start[0]) if start else 'None'))
if start: dump(start[0],22,600)
print('== 0x6bec20 起向前 0x40 B 原始字节')
print('   ',R[o-0x40:o+0x10].hex())
