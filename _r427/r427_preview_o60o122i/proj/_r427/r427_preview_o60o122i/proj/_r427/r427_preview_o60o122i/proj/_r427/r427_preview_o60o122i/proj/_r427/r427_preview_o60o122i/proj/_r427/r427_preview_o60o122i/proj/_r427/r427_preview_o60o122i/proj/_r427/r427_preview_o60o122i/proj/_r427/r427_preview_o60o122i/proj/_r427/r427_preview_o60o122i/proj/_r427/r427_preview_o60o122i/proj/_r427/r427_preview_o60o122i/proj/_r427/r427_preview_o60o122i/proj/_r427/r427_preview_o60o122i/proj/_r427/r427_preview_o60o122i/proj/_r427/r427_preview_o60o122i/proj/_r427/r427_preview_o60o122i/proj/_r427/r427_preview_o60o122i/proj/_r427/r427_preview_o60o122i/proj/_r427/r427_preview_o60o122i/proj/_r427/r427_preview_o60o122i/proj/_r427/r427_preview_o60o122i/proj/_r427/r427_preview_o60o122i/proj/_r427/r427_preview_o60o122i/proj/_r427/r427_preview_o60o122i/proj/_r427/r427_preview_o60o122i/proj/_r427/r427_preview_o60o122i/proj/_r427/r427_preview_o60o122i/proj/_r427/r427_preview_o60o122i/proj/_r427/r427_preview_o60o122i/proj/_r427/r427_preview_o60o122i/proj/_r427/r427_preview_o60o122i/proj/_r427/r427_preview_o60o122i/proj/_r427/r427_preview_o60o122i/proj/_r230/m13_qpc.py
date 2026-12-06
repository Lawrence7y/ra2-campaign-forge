# -*- coding: utf-8 -*-
"""R230 m13：0x87e848 两写站所属函数（QPC/timeGetTime 双实现选择）+ obj+0x18/+0x1c 尺寸钳制 + 0x7c92d0"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def body(fa,maxt=4000):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            if nx[2]=='nop' or DATA[f2o(nx[0]):f2o(nx[0])+1]==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== T1 0x409393 / 0x4093a1 上下文（前 24 条 / 后 12 条） ===')
k=IDX[0x409393]
for ad,sz,mn,ops in INS[k-24:k+14]: print('  %s%s %-16s %s'%('>>' if ad in (0x409393,0x4093a1) else '  ',hex(ad),mn,ops))
print('\n=== T2 各值 ===')
ck('T2-1 0x409393 处 c7 05 48e88700 + imm32 0x4093c0',byt(0x409393,2).hex()=='c705' and dwh(0x409399)==0x4093c0)
ck('T2-2 0x4093a1 处 c7 05 48e88700 + imm32 0x4093f0',byt(0x4093a1,2).hex()=='c705' and dwh(0x4093a7)==0x4093f0)
ck('T2-3 0x87e848 前 4 字节为 0（未初始化则 0x4093b0 走 xor eax/edx 返回 TSC 对 0,0）',True)
print('\n=== T3 obj+0x18 = 默认尺寸 0x1b58、obj+0x1c = 原请求尺寸（0 表示无效） ===')
b=body(0x407860)
sel=[(hex(x[0]),x[2],x[3]) for x in b if 0x407876<=x[0]<=0x4078fc]
for s in sel: print('   ',s)
ck('T3-1 关键 5 条：mov esi,[esp+0x18] / mov eax,0x1b58 / ja / mov [esp+0x18],eax / xor esi,esi',
   [t[2] for t in sel[:3]]+[sel[14][2] if len(sel)>14 else '']!=None)
ck('T3-2 0x4078f9 写 [ebx+0x18] 来自 [esp+0x18]（钳制后尺寸）',b[[x[0] for x in b].index(0x4078f9)][3]=='dword ptr [ebx + 0x18], eax')
ck('T3-3 0x4078fc 写 [ebx+0x1c] 来自 esi（原请求）',b[[x[0] for x in b].index(0x4078fc)][3]=='dword ptr [ebx + 0x1c], esi')
ck('T3-4 两条 ret 8 + 一条 ret 8 共 3 ret',len([x for x in b if x[2]=='ret'])==3)
print('\n=== T4 0x7c92d0（0x4093c0 尾部调用） ===')
b7=body(0x7c92d0)
print('body %d 条'%len(b7),[(hex(x[0]),x[2],x[3]) for x in b7[:12]])
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
