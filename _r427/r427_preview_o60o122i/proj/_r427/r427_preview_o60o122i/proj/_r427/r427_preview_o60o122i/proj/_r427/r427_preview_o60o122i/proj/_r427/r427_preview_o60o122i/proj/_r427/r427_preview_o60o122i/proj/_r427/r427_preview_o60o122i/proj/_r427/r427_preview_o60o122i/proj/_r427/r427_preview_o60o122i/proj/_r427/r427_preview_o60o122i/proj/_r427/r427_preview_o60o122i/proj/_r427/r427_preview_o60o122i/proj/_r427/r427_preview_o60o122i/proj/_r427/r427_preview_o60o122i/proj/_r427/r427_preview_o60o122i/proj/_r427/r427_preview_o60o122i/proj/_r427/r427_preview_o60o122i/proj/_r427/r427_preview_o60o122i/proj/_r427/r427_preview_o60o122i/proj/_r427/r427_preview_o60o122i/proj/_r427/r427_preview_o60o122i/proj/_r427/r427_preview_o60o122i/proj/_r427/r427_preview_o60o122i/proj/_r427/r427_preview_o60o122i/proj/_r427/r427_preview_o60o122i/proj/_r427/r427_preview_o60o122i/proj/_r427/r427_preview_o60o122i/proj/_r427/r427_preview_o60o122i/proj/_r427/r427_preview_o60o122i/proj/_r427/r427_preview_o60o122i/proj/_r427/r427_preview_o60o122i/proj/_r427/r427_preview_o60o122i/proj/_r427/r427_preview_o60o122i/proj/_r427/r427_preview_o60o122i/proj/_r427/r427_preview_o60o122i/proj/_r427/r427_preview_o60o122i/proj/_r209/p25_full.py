# -*- coding: utf-8 -*-
"""call 计数权威口径（订正 R209 自错 E6：disasm_lite(buf) 遇无效字节即停，分块循环 cur+=n 会跳过该块剩余部分）。
本脚本：全 .text 逐块解码，若 disasm_lite 提前停则前进 1 字节重同步（recursive-descent 不可用时唯一可靠法）。
并与字节级 E8 扫描+resync 双口径互相验证。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TGT=[0x410a60,0x410b90,0x475540,0x475610,0x510f60,0x510fb0,0x510e10,0x5117d0,0x526b00,0x526810,0x510d10,0x510ed0,0x502d30,0x5113f0,0x510cf0,0x510e10]
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; end=lo+S['rawsize']
raw=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cnt={t:[] for t in TGT}; nins=0; cur=0; restarts=0
while cur<len(raw):
    n=min(0x10000,len(raw)-cur)
    buf=raw[cur:cur+n]
    consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,lo+cur):
        consumed=a+sz-(lo+cur); nins+=1
        if mn=='call':
            for t in TGT:
                if op=='0x%x'%t: cnt[t].append(a)
    if consumed<n:
        # 该块在 consumed 处停住：前进 1 字节重同步，剩余部分重新解码
        if consumed==0: cur+=1; restarts+=1
        else: cur+=consumed
        if consumed<n and consumed>0: cur+=1; restarts+=1
    else:
        cur+=n
print('full-coverage decode: ins=%d restarts=%d bytes=%d'%(nins,restarts,len(raw)))
# 字节级 E8 独立口径
b={t:[] for t in TGT}
for i in range(len(raw)-5):
    if raw[i]==0xE8:
        t=lo+i+5+struct.unpack_from('<i',raw,i+1)[0]
        if t in b: b[t].append(lo+i)
print('%-9s %-7s %-7s %s'%('target','decoded','bytes','equal'))
for t in TGT:
    d=set(cnt[t]); bb=set(b[t])
    print('0x%-7x %-7d %-7d %-6s diff_dec_only=%s diff_bytes_only=%s'%(t,len(d),len(bb),d==bb,
        [hex(x) for x in sorted(d-bb)][:6],[hex(x) for x in sorted(bb-d)][:6]))
print('=== 关键目标终局计数')
for t in (0x410a60,0x410b90,0x475540,0x475610,0x510f60,0x510fb0,0x510e10,0x5117d0,0x510d10,0x510ed0):
    print('  0x%-7x decoded=%d bytes=%d'%(t,len(set(cnt[t])),len(set(b[t]))))
