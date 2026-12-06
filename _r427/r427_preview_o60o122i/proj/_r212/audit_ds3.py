# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
IMM=2
def cfg(entry, cap=200000):
    seen={}; stack=[entry]; n=0
    while stack and n<cap:
        a=stack.pop()
        while True:
            if a in seen: break
            o=X.r2o(a)
            if o is None: break
            g=list(md.disasm(RAW[o:o+16],a))
            if not g: break
            i=g[0]; seen[a]=i; n+=1
            end=a+i.size; m=i.mnemonic
            if m=='ret': break
            if m=='jmp':
                if i.operands and i.operands[0].type==IMM: a=i.operands[0].imm; continue
                break
            if m.startswith('j') and i.operands and i.operands[0].type==IMM:
                stack.append(i.operands[0].imm); a=end; continue
            a=end
    addrs=sorted(seen)
    return seen, len(addrs), sum(seen[x].size for x in addrs), (addrs[0],addrs[-1]+seen[addrs[-1]].size), [x for x in addrs if seen[x].mnemonic=='ret']
for name,e in [('C3 0x7d3482',0x7d3482),('C5 0x7d3679',0x7d3679),('C8 0x7d5f31',0x7d5f31),('C9 0x7cd917',0x7cd917),('C13 WinMain 0x6bb9a0',0x6bb9a0)]:
    s,n,b,rng,rets=cfg(e)
    print('%-22s ins=%d bytes=%d lo=%x hi=%x rets=%d %s'%(name,n,b,rng[0],rng[1],len(rets),[hex(x) for x in rets][:8]))
    if e in (0x7d3482,0x6bb9a0):
        print('   cover:',{hex(t):(t in s) for t in ((0x6be0cb,0x6be14e,0x6be15b) if e==0x6bb9a0 else (0x7d3620,0x7d362f,0x7d34b0,0x7d3537,0x7d360e))})
        if e==0x6bb9a0:
            pass
# C13: 段内 rel 目标扫描（修正版，逐字节 E8/E9/0F8x）
T=X.B['.text']; lo,hi=T['rawptr'],T['rawptr']+T['rawsize']
tgts={0x6be0cb,0x6be14e,0x6be15b,0x6be1c0}
found={t:[] for t in tgts}
for fo in range(lo,hi-6):
    b=RAW[fo]
    if b in (0xE8,0xE9) :
        rel=struct.unpack_from('<i',RAW,fo+1)[0]; t=T['va']+(fo-lo)+5+rel
        if t in found and fo>=lo+6:
            found[t].append((hex(T['va']+(fo-lo)),'E8/E9'))
    elif b==0x0F and 0x80<=RAW[fo+1]<=0x8F:
        rel=struct.unpack_from('<i',RAW,fo+2)[0]; t=T['va']+(fo-lo)+6+rel
        if t in found:
            found[t].append((hex(T['va']+(fo-lo)),'0f%02x'%RAW[fo+1]))
print('C13 rel-target hits:',{hex(k):v for k,v in found.items()})
# 自检：0x6be139 的 je 应命中 0x6be14e
o=X.r2o(0x6be139); print('selfcheck 0x6be139 bytes',RAW[o:o+6].hex(), list(md.disasm(RAW[o:o+6],0x6be139)))
# 全文件 imm32 引用（0x6be0cb / 0x6be1c0），4 对齐与非对齐
for val in (0x6be0cb,0x6be1c0,0x6be14e,0x6be15b):
    pat=struct.pack('<I',val); pos=[]; p=RAW.find(pat)
    while p!=-1:
        name,va=None,None
        for nn,s in X.B.items():
            if s['rawptr']<=p<s['rawptr']+s['rawsize']: name,va=nn,s['va']+(p-s['rawptr']); break
        pos.append((hex(p),'al4' if p%4==0 else 'unal4',name,hex(va) if va else None))
        p=RAW.find(pat,p+1)
    print('imm32 %#x -> n=%d %s'%(val,len(pos),pos[:12]))
# C3 线性（skipdata=False）再次确认 429/143 与整段边界
o=X.r2o(0x7d3482)
seq=list(md.disasm(RAW[o:X.r2o(0x7d3660)],0x7d3482))
print('C3 seg 0x7d3482..0x7d362f ins=%d bytes=%d'%(len([i for i in seq if i.address<0x7d362f]),sum(i.size for i in seq if i.address<0x7d362f)))
# C5 完整掩码
s5,_,_,_,_=cfg(0x7d3679); print('C5 full ins=%d bytes=%d end=%x'%(len(s5),sum(v.size for v in s5.values()),max(s5)+s5[max(s5)].size))
# C12 四个 call 目标全表（0x7cbed3 站点全部列出）
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False; mdl.skipdata=True
reg=[i for i in mdl.disasm_lite(RAW[X.r2o(0x7cbd80):X.r2o(0x7cbe00)],0x7cbd80)]
print('C12 region calls:',[(hex(i[0]),i[3]) for i in reg if i[2]=='call'])
