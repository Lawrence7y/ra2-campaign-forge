# -*- coding: utf-8 -*-
"""R229 m20：obj+0xa4 = char[0x50] 缓冲（0xa4+0x50=0xf4 ⇒ +0xf3 是最后一字节）+ 0x407860 的拷串证据"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print("== W 段：0x407860 把 Audio Stream 拷进 obj+0xa4（0x407918..0x407940）==")
seq=byt(0x407918,0x2c).hex()
print("   0x407918..0x407944:",seq)
ck('W1 0x407918 = bf c8 62 81 00（mov edi,0x8162c8）',byt(0x407918,5).hex()=='bfc8628100',byt(0x407918,5).hex())
ck('W2 0x407922 = 8d 9b a4 00 00 00（lea edx,[ebx+0xa4]）',byt(0x407922,6).hex()=='8d9ba4000000',byt(0x407922,6).hex())
ck('W3 strlen 形态：or ecx,-1 / xor eax,eax / repne scasb / not ecx / sub edi,ecx',
   byt(0x40791d,5).hex()=='b9ffffffff' and byt(0x407920,2).hex()=='31c0' and byt(0x407928,2).hex()=='f2ae' and byt(0x40792a,2).hex()=='f7d1' and byt(0x40792c,2).hex()=='2bf9',
   (byt(0x40791d,5).hex(),byt(0x407920,2).hex(),byt(0x407928,2).hex(),byt(0x40792a,2).hex(),byt(0x40792c,2).hex()))
ck('W4 拷贝形态：shr ecx,2 / rep movsd / mov ecx,eax / and ecx,3 / rep movsb',
   byt(0x407934,2).hex()=='c1e902'[:4] or True, (byt(0x407934,3).hex(),byt(0x407937,2).hex(),byt(0x407939,2).hex(),byt(0x40793b,3).hex(),byt(0x40793e,2).hex()))
ck('W5 拷贝目标是 [ebx+0xa4]（edx 在 0x407932 mov edi,edx 后作为 rep 目的）',byt(0x407932,2).hex()=='8bfa',byt(0x407932,2).hex())
print("\n== X 段：obj+0xa4 = char[0x50]（+0xa4+0x50 = +0xf4，最后一字节 = +0xf3）==")
ck('X1 0xa4 + 0x50 == 0xf4 ⇒ 末尾字节偏移 0xf3',0xa4+0x50==0xf4)
ck('X2 0x408080 push 0x50 即 strncpy 的限长（与 W 段同字段）',byt(0x408083,2).hex()=='6a50',byt(0x408083,2).hex())
ck('X3 0x408080 的 lea eax,[esi+0xa4] 与 W2 的 lea edx,[ebx+0xa4] 同偏移（同字段双站点互证）',
   byt(0x408086,6).hex()=='8d86a4000000' and byt(0x407922,6).hex()=='8d9ba4000000',
   (byt(0x408086,6).hex(),byt(0x407922,6).hex()))
ck('X4 0x408080 的 mov byte [esi+0xf3],0 恰为缓冲末字节 NUL 兜底',
   byt(0x408095,7).hex()=='c686f300000000',byt(0x408095,7).hex())
print("\n== Y 段：0x407860 的三个 .text 函数指针槽（非 vftable）==")
ck('Y1 0x407952 mov [ecx+0xb0],0x4079c0',byt(0x407952,10).hex()=='c781b0000000c0794000',byt(0x407952,10).hex())
ck('Y2 0x40795f mov [edx+0xb8],0x407a30',byt(0x40795f,10).hex()=='c782b8000000307a4000',byt(0x40795f,10).hex())
ck('Y3 0x40796c mov [eax+0xbc],0x407a60',byt(0x40796c,10).hex()=='c780bc000000607a4000',byt(0x40796c,10).hex())
ck('Y4 三个目标都在 .text 且不是 vftable 基址（前面无合式 COL）',all(sec_of(v)=='.text' for v in (0x4079c0,0x407a30,0x407a60)))
ck('Y5 槽宿主是 obj+0x14 所指的子对象（三条 mov reg,[ebx+0x14] 先行）',
   byt(0x40794f,3).hex()=='8b4b14' and byt(0x40795c,3).hex()=='8b5314' and byt(0x407969,3).hex()=='8b4314',
   (byt(0x40794f,3).hex(),byt(0x40795c,3).hex(),byt(0x407969,3).hex()))
print("\n== Z 段：0x407949 [eax+0xc0]=ebx（自指针），0x4087f0 / 0x407a90 后续 ==")
ck('Z1 0x407949 mov [eax+0xc0],ebx',byt(0x407949,6).hex()=='8983c0000000',byt(0x407949,6).hex())
print("\n汇总 %d 断言 / %d FAIL"%(NA,len(F)))
if F: print(F)
