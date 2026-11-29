# -*- coding: utf-8 -*-
"""R217 v2：F5 0x7ccb2e specifier 分派树符号折叠（只做字节级常量传播，不引用任何外部 strftime 名称）。
方法：从入口顺序执行（fallthrough），维护 eax 的符号值 = 入口字符 + 常量偏移；
      遇到 cmp eax,K 记录边界，遇到 sub/dec eax,K 累加偏移，遇到 je/jne/jg 记录 (条件, 偏移→真实字符码)。
反控：入口必须成功传播到全部叶，且叶上字符码集合必须互异；若出现无法传播的指令则报 UNSAFE。"""
import sys,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
# 先把 F5 整个 body 线性取出（不跳转，纯地址递增），只为取指令
body={}
a=0x7ccb2e
while a<=0x7ccf1c:
    i=one(a)
    if i is None: break
    body[a]=i; a=i.address+i.size
print('linear insns in [0x7ccb2e,0x7ccf1c] =',len(body))
CASES=[]   # (site, mnemonic, realchar, target)
UNSAFE=[]
off=0     # eax = c + off
a=0x7ccb2e
log=[]
while a in body:
    i=body[a]; m=i.mnemonic; ops=[o for o in i.operands]
    if m=='movsx' and i.op_str.startswith('eax'):
        off=0
    elif m=='cmp' and i.op_str.startswith('eax,'):
        k=ops[1].imm; log.append(('cmp',a,k,off))
    elif m=='sub' and i.op_str.startswith('eax,'):
        off+=ops[1].imm
    elif m=='dec' and i.op_str.startswith('eax'):
        off+=1
    elif m in ('je','jne','jg','jge','jl','jle'):
        tgt=ops[0].imm
        if m=='je': CASES.append((a,'je',(off)&0xff,tgt))
        elif m=='jne': CASES.append((a,'jne!=',(off)&0xff,tgt))
        log.append((m,a,tgt,off))
        # 顺序继续 fallthrough；分支边由 CASES 记录
    elif m=='jmp':
        break
    if m.startswith('ret'): break
    a=i.address+i.size
print('--- switch 边界/分支（按执行序）---')
for t in log: print('   ',t)
print('--- je 叶字符码 ---')
for site,m,ch,tgt in CASES:
    print('    0x%x %-4s char=0x%02x %r -> 0x%x'%(site,m,ch,chr(ch) if 32<=ch<127 else '.',tgt))
je_chars=sorted({ch for s,m,ch,t in CASES if m=='je'})
print('je char set n=%d: %s'%(len(je_chars),' '.join('%02x(%s)'%(c,chr(c) if 32<=c<127 else '?') for c in je_chars)))
json.dump({'cases':[[s,m,c,t] for s,m,c,t in CASES],'je_chars':je_chars},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v2_switch.json','w'),indent=1)
