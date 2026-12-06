# -*- coding: utf-8 -*-
"""主会话独立复算（§2.12 规则 D）：对 exec 卡 T1-T9 全部数字重算，方法学与子代理不同：
用「线性 disasm_lite 分块 + 入口到首个超出可达集的 ret 边界交叉验证」双口径。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1200):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i
            mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
            a+=i.size
    return ins
def summ(t,name,cap=0x1200):
    ins=rec(t,cap); ks=sorted(ins)
    rets=[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
    print('%-14s 0x%-7x ins=%3d [0x%x,0x%x) rets=%d %s'%(name,t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,len(rets),rets))
    return ins
i1=summ(0x526b00,'zeroinit')
i2=summ(0x526810,'namefind')
i3=summ(0x5257c0,'int_write_B')
i4=summ(0x5275c0,'int_write_A')
i5=summ(0x528a10,'str_read')
i6=summ(0x528660,'str_write')
i7=summ(0x734e60,'ctor/parse?')
i8=summ(0x7c91d0,'strncpy')
# i3 三条返回路径是否全 al=1
print('--- 0x5257c0 ret 前驱')
for a in sorted(i3):
    if i3[a].mnemonic.startswith('ret'):
        for b in range(a-8,a):
            if b in i3: print('   %04x %-22s %-30s'%(b,i3[b].bytes.hex(),i3[b].mnemonic+' '+i3[b].op_str))
# 0x526b00 zero-write target
print('--- 0x526b00 全条')
for a in sorted(i1): print('   %04x %-18s %s'%(a,i1[a].bytes.hex(),i1[a].mnemonic+' '+i1[a].op_str))
# 0x7c91d0 是否含 rep movs
print('--- 0x7c91d0 rep/loop 检出: rep=', sum(1 for a in i8 if 'rep' in i8[a].mnemonic))
# 0x528a10 对 0x889f64 的引用
print('--- 0x528a10 中 0x889f64 引用:', [hex(a) for a in sorted(i5) if '0x889f64' in i5[a].op_str])
# 独立口径：线性 64KB 扫描 .text 统计 call 目标
CALLS=[0x410a60,0x410b90,0x475540,0x475610,0x510fb0,0x510e10,0x510f60,0x5117d0]
cnt={c:[] for c in CALLS}
TXT=[s for s in P.SECS if s['name']=='.text'][0]
cur=TXT['lo']; end=TXT['lo']+TXT['vsize']; nins=0
while cur<end:
    n=min(0x10000,end-cur)
    for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur):
        nins+=1
        if mn=='call':
            for c in CALLS:
                if op=='0x%x'%c: cnt[c].append(a)
    cur+=n
print('--- linear scan ins=%d'%nins)
for c in CALLS: print('   call 0x%-7x n=%d %s'%(c,len(cnt[c]),[hex(x) for x in cnt[c][:12]]))
# 反控
print('CONTROLS')
print('  [C1] 0x526b00 must be 4 ->', len(i1)==4)
print('  [C2] 0x526810 120 ->', len(i2)==120)
print('  [C3] 0x528a10 174 ->', len(i5)==174)
print('  [C4] 0x410a60 call count 6 ->', len(cnt[0x410a60])==6)
print('  [C5] 0x410b90 call count 2 ->', len(cnt[0x410b90])==2)
print('  [C6] 0x510f60 call count 18 ->', len(cnt[0x510f60])==18)
print('  [C7-neg] 0x90000000 must be empty ->', len(rec(0x90000000,0x100))==0)
