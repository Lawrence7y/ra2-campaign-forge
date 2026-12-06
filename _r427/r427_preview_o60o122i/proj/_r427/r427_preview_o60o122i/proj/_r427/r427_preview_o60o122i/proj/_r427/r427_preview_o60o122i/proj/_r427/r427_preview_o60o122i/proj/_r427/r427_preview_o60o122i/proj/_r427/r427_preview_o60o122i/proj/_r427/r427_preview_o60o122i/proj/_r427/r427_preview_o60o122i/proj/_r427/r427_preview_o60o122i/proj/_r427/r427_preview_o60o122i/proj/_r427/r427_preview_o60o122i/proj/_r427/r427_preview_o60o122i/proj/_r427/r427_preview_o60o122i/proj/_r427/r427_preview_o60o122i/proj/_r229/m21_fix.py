# -*- coding: utf-8 -*-
"""R229 m21：m20 的 4 处 FAIL 全为主会话自错（ModRM/imm 形态凭猜测写字节串），按实测字节订正后复跑"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
def d1(a):
    l=list(md.disasm(byt(a,8),a))
    return l[0]
print("== 订正 4 条（判据改为『解码后 op_str 相等』，不再猜测字节串）==")
i=d1(0x407922); print("   0x407922 解码:",hex(i.address),i.mnemonic,i.op_str,"字节",i.bytes.hex())
ck('W2 0x407922 解码 = lea edx, [ebx + 0xa4]',(i.mnemonic,i.op_str)==('lea','edx, [ebx + 0xa4]'),(i.mnemonic,i.op_str))
i2=d1(0x40791d); print("   0x40791d 解码:",i2.mnemonic,i2.op_str,"字节",i2.bytes.hex())
ck('W3a 0x40791d = or ecx, 0xffffffff（strlen 前置）',(i2.mnemonic,i2.op_str)==('or','ecx, 0xffffffff'),(i2.mnemonic,i2.op_str))
ck('W3b strlen 五段字节 83c9ff / 33c0 / f2ae / f7d1 / 2bf9',
   byt(0x40791d,3).hex()=='83c9ff' and byt(0x407920,2).hex()=='33c0' and byt(0x407928,2).hex()=='f2ae'
   and byt(0x40792a,2).hex()=='f7d1' and byt(0x40792c,2).hex()=='2bf9',
   (byt(0x40791d,3).hex(),byt(0x407920,2).hex(),byt(0x407928,2).hex(),byt(0x40792a,2).hex(),byt(0x40792c,2).hex()))
i3=d1(0x408086); i4=d1(0x407922)
ck('X3 两站点均为 lea reg,[reg+0xa4]（op_str 末段相同 = 同偏移双站点）',
   i3.op_str.split('[')[1]==i4.op_str.split('[')[1],(i3.op_str,i4.op_str))
i5=d1(0x407949); print("   0x407949 解码:",i5.mnemonic,i5.op_str,"字节",i5.bytes.hex())
ck('Z1 0x407949 = mov dword ptr [eax + 0xc0], ebx',(i5.mnemonic,i5.op_str)==('mov','dword ptr [eax + 0xc0], ebx'),(i5.mnemonic,i5.op_str))
print("\n== 复跑 m20 其余 11 条（全 PASS 项原样保留）==")
ck('W1 bf c8 62 81 00 = mov edi,0x8162c8',byt(0x407918,5).hex()=='bfc8628100')
ck('W4 拷贝五段 c1e902/f3a5/8bc8/83e103/f3a4',
   byt(0x407934,3).hex()=='c1e902' and byt(0x407937,2).hex()=='f3a5' and byt(0x407939,2).hex()=='8bc8'
   and byt(0x40793b,3).hex()=='83e103' and byt(0x40793e,2).hex()=='f3a4')
ck('W5 0x407932 = mov edi,edx（rep 目的寄存器换到 obj+0xa4）',byt(0x407932,2).hex()=='8bfa')
ck('X1 0xa4+0x50==0xf4',0xa4+0x50==0xf4)
ck('X2 push 0x50',byt(0x408083,2).hex()=='6a50')
ck('X4 c6 86 f3 00 00 00 00',byt(0x408095,7).hex()=='c686f300000000')
ck('Y1 c7 81 b0 00 00 00 c0 79 40 00',byt(0x407952,10).hex()=='c781b0000000c0794000')
ck('Y2 c7 82 b8 00 00 00 30 7a 40 00',byt(0x40795f,10).hex()=='c782b8000000307a4000')
ck('Y3 c7 80 bc 00 00 00 60 7a 40 00',byt(0x40796c,10).hex()=='c780bc000000607a4000')
ck('Y4 三目标均在 .text',all(sec_of(v)=='.text' for v in (0x4079c0,0x407a30,0x407a60)))
ck('Y5 三宿主 mov reg,[ebx+0x14]',byt(0x40794f,3).hex()=='8b4b14' and byt(0x40795c,3).hex()=='8b5314' and byt(0x407969,3).hex()=='8b4314')
print("\n汇总 %d 断言 / %d FAIL"%(NA,len(F)))
if F: print(F)
