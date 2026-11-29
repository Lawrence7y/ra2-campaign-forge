import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
print('== 0x6bd820..0x6bd870')
for i in X.insns(0x6bd820,28,512): print('  %08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 0x6bd83d 字节上下文')
R=X.RAW; print('  ',R[X.r2o(0x6bd838):X.r2o(0x6bd838)+0x18].hex())
print('== 表二消费 0x7cbed3 调用者')
import re
T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
h=[]
va=lo
while va<hi:
    end=min(va+64*1024,hi)
    for ins in X.md_l.disasm_lite(R[X.r2o(va):X.r2o(end-1)+1],va):
        if ins[2]=='call':
            m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m and int(m.group(1),16)==0x7cbed3: h.append(ins[0])
    va=end
print('  0x7cbed3 callers:',[hex(x) for x in h])
