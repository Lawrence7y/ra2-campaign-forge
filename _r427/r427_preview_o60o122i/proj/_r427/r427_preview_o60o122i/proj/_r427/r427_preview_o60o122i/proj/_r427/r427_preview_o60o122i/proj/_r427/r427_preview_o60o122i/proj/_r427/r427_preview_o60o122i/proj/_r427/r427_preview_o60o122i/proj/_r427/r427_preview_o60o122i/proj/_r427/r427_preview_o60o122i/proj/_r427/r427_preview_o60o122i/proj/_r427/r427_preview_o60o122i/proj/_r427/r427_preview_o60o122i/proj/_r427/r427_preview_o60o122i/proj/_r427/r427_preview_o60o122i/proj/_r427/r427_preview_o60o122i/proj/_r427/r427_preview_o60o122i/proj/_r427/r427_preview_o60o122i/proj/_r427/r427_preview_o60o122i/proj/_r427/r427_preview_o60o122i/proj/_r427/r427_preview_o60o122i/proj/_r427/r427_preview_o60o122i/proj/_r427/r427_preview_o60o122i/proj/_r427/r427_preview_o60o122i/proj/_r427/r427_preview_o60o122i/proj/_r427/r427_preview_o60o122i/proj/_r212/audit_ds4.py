# -*- coding: utf-8 -*-
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW=X.RAW
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True; md.skipdata=False
def dump(va,n,tag):
    o=X.r2o(va); print('--- %s @%x'%(tag,va))
    for i in md.disasm(RAW[o:o+n],va): print('   %x %-9s %s'%(i.address,i.mnemonic,i.op_str))
# C8: 0x7d5f31..0x7d5f70 确认 0x87cba8/0x87cc38 是指令操作数
dump(0x7d5f31,0x50,'C8 0x7d5f31..0x7d5f70')
# C8: 全 339 字节体里 imm/内存位移 出现位置
o=X.r2o(0x7d5f31)
for i in md.disasm(RAW[o:o+339],0x7d5f31):
    for op in i.operands:
        if op.type==2 and op.imm in (0x87cba8,0x87cc38): print('  C8 imm hit %x %s %s'%(i.address,i.mnemonic,i.op_str))
        if op.type==3 and op.mem.disp in (0x87cba8,0x87cc38): print('  C8 mem hit %x %s %s'%(i.address,i.mnemonic,i.op_str))
# C13: 谁跳到 0x7b8724 / 该处是什么；顺带看 WinMain CFG 尾
dump(0x7b8710,0x30,'C13 0x7b8710 (CFG 尾)')
T=X.B['.text']; lo,hi=T['rawptr'],T['rawptr']+T['rawsize']
for tgt in (0x7b8724,):
    pat=struct.pack('<i',tgt); hits=[]
    for fo in range(lo,hi-5):
        pass
    print('jmp-target scan skipped for',hex(tgt))
# 用 CFG 复跑并打印所有 ret 与最后 5 条
def cfg(entry,cap=200000):
    seen={}; stack=[entry]; n=0
    while stack and n<cap:
        a=stack.pop()
        while True:
            if a in seen: break
            o=X.r2o(a)
            if o is None: break
            g=list(md.disasm(RAW[o:o+16],a))
            if not g: break
            i=g[0]; seen[a]=i; n+=1; end=a+i.size; m=i.mnemonic
            if m=='ret': break
            if m=='jmp':
                if i.operands and i.operands[0].type==2: a=i.operands[0].imm; continue
                break
            if m.startswith('j') and i.operands and i.operands[0].type==2:
                stack.append(i.operands[0].imm); a=end; continue
            a=end
    return seen
s=cfg(0x6bb9a0); ad=sorted(s)
print('C13 cfg ins=%d bytes=%d lo=%x hi_end=%x'%(len(ad),sum(s[x].size for x in ad),ad[0],ad[-1]+s[ad[-1]].size))
print('C13 last 5:',[(hex(x),s[x].mnemonic,s[x].op_str) for x in ad[-5:]])
print('C13 any insn in cfg >0x6be200:',[(hex(x),s[x].mnemonic,s[x].op_str) for x in ad if x>0x6be200][:10],'count=',len([x for x in ad if x>0x6be200]))
print('C13 jmp sites in cfg:',[(hex(x),s[x].op_str) for x in ad if s[x].mnemonic=='jmp'])
# C6: 全 .text 线性两种计数（skipdata on/off）+ 指令类型分布
mdl=Cs(CS_ARCH_X86,CS_MODE_32); mdl.detail=False; mdl.skipdata=True
mdl2=Cs(CS_ARCH_X86,CS_MODE_32); mdl2.detail=False; mdl2.skipdata=False
tot=0; db=0; calls=0; mn=collections.Counter()
off=lo
while off<hi:
    ch=RAW[off:min(off+0x10000,hi)]; va=T['va']+(off-lo)
    for i in mdl.disasm_lite(ch,va):
        tot+=1; mn[i[2]]+=1
        if i[2]=='call': calls+=1
        if i[2] in ('.byte','db'): db+=1
    off+=0x10000
print('C6 lite skipdata total=%d  db-pseudo=%d  real=%d  calls=%d'%(tot,db,tot-db,calls))
print('C6 top mnemonics:',mn.most_common(12))
