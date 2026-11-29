import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
print('== 0x6bec20 前 40 条（含前置上下文 0x6bebd0 起）')
for i in X.insns(0x6bebd0,45,600): print('  %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('== 找 0x6bec20 的函数起点（向前扫 0x90/int3/ret 边界）')
o=X.r2o(0x6bec20)
seg=R[o-0x120:o]
# 向前找最近 ret/c3 后跟 0x90 的位置
import re as _re
pos=[m.end() for m in _re.finditer(rb'\xc3(\x90{2,}|\xcc{2,})',seg)]
print('   前导边界候选:',[hex(0x6bec20-0x120+p) for p in pos][-6:])
print('== 全 .text 内 rel32 目标 = 0x7b86b0 的 E8/E9 站点')
hits={'call':[],'jmp':[]}
CH=64*1024; va=lo
while va<hi:
    end=min(va+CH,hi)
    for ins in X.md_l.disasm_lite(R[X.r2o(va):X.r2o(end-1)+1],va):
        if ins[2] in ('call','jmp'):
            m=_re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m and int(m.group(1),16)==0x7b86b0: hits[ins[2]].append(ins[0])
    va=end
print('  ',{k:[hex(x) for x in v] for k,v in hits.items()})
print('== 全 .text 内 rel32 目标 = 0x6bec20 的站点')
h2={'call':[],'jmp':[]}
va=lo
while va<hi:
    end=min(va+CH,hi)
    for ins in X.md_l.disasm_lite(R[X.r2o(va):X.r2o(end-1)+1],va):
        if ins[2] in ('call','jmp'):
            m=_re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m and int(m.group(1),16)==0x6bec20: h2[ins[2]].append(ins[0])
    va=end
print('  ',{k:[hex(x) for x in v] for k,v in h2.items()})
print('== 0x89a29c dword 站点（全镜像）')
t=struct.pack('<I',0x89a29c); i=R.find(t); st=[]
while i>=0:
    va=None
    for s in X.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr'])
    st.append((va,i)); i=R.find(t,i+1)
for va,off in st: print('   %08x  sec=%s  ctx=%s'%(va,X.sec_of(va),R[off-8:off+12].hex()))
