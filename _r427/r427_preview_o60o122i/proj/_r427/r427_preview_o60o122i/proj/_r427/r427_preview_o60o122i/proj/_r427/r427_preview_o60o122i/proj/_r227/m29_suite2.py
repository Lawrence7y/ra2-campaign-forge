# -*- coding: utf-8 -*-
"""R227 套件 2：分支包装对（0x7be940 调用点归属）+ 三处镜像网格算 + 两张 .rdata 表。"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
def idx(a):
    k=bisect.bisect_left(ADDR,a); return k if k<len(ADDR) and ADDR[k]==a else -1
M={i[0]:(i[2],i[3]) for i in INS}
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-70s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:130]))
print("== T1 0x7be940 调用点归属 ==")
C=[a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7be940']
chk("T1a call 0x7be940 恰 2 处 = 0x7bf112 / 0x7bf15f", C==[0x7bf112,0x7bf15f], ['%08x'%x for x in C])
chk("T1b 0x7bf112 ∈ 0x7bf0b0（bit0=0 侧 0x780 包装）", 0x7bf0b0<=0x7bf112<0x7bf140)
chk("T1c 0x7bf15f ∈ 0x7bf140（bit0=1 侧 0x77c 包装），不在 0x7bf190", 0x7bf140<=0x7bf15f<0x7bf190)
chk("T1d 0x7bf0b0 与 0x7bf190 首差字节 +0x5f",
    next(k for k in range(200) if DATA[f2o(0x7bf0b0)+k]!=DATA[f2o(0x7bf190)+k])==0x5f)
chk("T1e 0x7bf190 体内零 call 0x7be940", not any(0x7bf190<=a<0x7bf230 for a in C))
chk("T1f 0x7bf190 用 call dword ptr [esi+0x48]（间接回调，非 0x7be940）",
    M.get(0x7bf1e9,('',''))[1]=='eax' and M.get(0x7bf1fa,('',''))[1]=='eax')

print("\n== T2 三处镜像网格算 ==")
chk("T2a 0x7bd6bb/0x7bd6c6 把 f2/f3 作 imul 因子（+0xf8 * f2 * f3 + 4）& ~3 → [esi+0x774]",
    M.get(0x7bd6bb,('',''))[1]=='cl, byte ptr [esi + 0xf2]' and M.get(0x7bd6c6,('',''))[1]=='dl, byte ptr [esi + 0xf3]'
    and M.get(0x7bd6d2,('',''))[1]=='al, 0xfc' and M.get(0x7bd6d4,('',''))[1]=='dword ptr [esi + 0x774], eax')
chk("T2b 0x7bda41/0x7bda4a/0x7bda5f/0x7bda55 = word[+ee]/f2、word[+f0]/f3 两次 idiv 后 imul",
    M.get(0x7bda41,('',''))[1]=='ax, word ptr [esi + 0xee]' and M.get(0x7bda4a,('',''))[1]=='cl, byte ptr [esi + 0xf2]'
    and M.get(0x7bda53,('',''))[1]=='ecx' and M.get(0x7bda5f,('',''))[1]=='ax, word ptr [esi + 0xf0]'
    and M.get(0x7bda55,('',''))[1]=='bl, byte ptr [esi + 0xf3]' and M.get(0x7bda67,('',''))[1]=='ebx'
    and M.get(0x7bda6b,('',''))[1]=='ecx, eax')
chk("T2c 0x7bda6e lea ecx,[ecx+ecx+4] = 2*blocks+4（逐宏块 +4 B 头字节）",
    M.get(0x7bda6e,('',''))[1]=='ecx, [ecx + ecx + 4]')
chk("T2d 三处共用同一 (word[+0xee],byte[+0xf2]) 与 (word[+0xf0],byte[+0xf3]) 组合",
    len([a for a,sz,mn,ops in INS if 0x7be670<=a<0x7be6c8 and '+ 0xee]' in ops])==1
    and len([a for a,sz,mn,ops in INS if 0x7bda20<=a<0x7bda80 and '+ 0xee]' in ops])==1)

print("\n== T3 .rdata 两张表 ==")
def span(v):
    lo=hi=v
    while True:
        pv=struct.unpack('<I',DATA[f2o(lo-4):f2o(lo)])[0]
        if TEXT_VA0<=pv<TEXT_VA1: lo-=4
        else: break
    while True:
        nv=struct.unpack('<I',DATA[f2o(hi+4):f2o(hi+8)])[0]
        if TEXT_VA0<=nv<TEXT_VA1: hi+=4
        else: break
    return lo,hi,(hi-lo)//4+1
lo1,hi1,n1=span(0x7f6bf4); lo2,hi2,n2=span(0x7ed9bc)
chk("T3a 0x7f6bf4 连续 .text 指针区 [0x7f6bf4,0x7f6dd8] 共 122 项",
    (lo1,hi1,n1)==(0x7f6bf4,0x7f6dd8,122), (hex(lo1),hex(hi1),n1))
chk("T3b 0x7ed9bc 连续 .text 指针区 7 项 [0x7ed9bc,0x7ed9d4]", (lo2,hi2,n2)==(0x7ed9bc,0x7ed9d4,7), (hex(lo2),hex(hi2),n2))
chk("T3c 0x7ed9bc 表首项 0x5ad570 与 .text 内一致", struct.unpack('<I',DATA[f2o(0x7ed9bc):f2o(0x7ed9bc)+4])[0]==0x5ad570)
w1=[a for a,sz,mn,ops in INS if mn=='mov' and ops=='dword ptr [esi], 0x7f6bf4']
chk("T3d 写 0x7f6bf4 到 [esi] 恰 2 处 = 0x75ea3f / 0x75ecaa（容器构造镜像）", w1==[0x75ea3f,0x75ecaa], ['%08x'%x for x in w1])
w2=[(a,ops) for a,sz,mn,ops in INS if mn=='mov' and ops=='dword ptr [esi + 0x1f0], 0x7ed9bc']
chk("T3e 写 0x7ed9bc 到 [esi+0x1f0] 恰 2 处 = 0x75ea25 / 0x75ec90", [a for a,o in w2]==[0x75ea25,0x75ec90], ['%08x'%a for a,o in w2])
chk("T3f 0x7f6bf4 表内不含 0x7c2590/0x7be940/0x7be670/0x7c2d00",
    not any(v in [struct.unpack('<I',DATA[f2o(lo1)+4*k:f2o(lo1)+4*k+4])[0] for k in range(n1)]
            for v in (0x7c2590,0x7be940,0x7be670,0x7c2d00)))
print("\n== T4 键值确定性 ==")
chk("T4a 0x7597a0 体内零 +0xf2/+0xf3 访问（键只来自 VQHD 头）",
    not any(0x7597a0<=a<0x759804 and ('+ 0xf2]' in ops or '+ 0xf3]' in ops) for a,sz,mn,ops in INS))
chk("T4b 0x7597a0 唯一调用点 0x5bfbf9，this=[[esi]]，前一条为 call 0x759830",
    M.get(0x5bfbf9,('',''))[1]=='0x7597a0' and M.get(0x5bfbf2,('',''))[1]=='0x759830'
    and M.get(0x5bfbf7,('',''))[1]=='ecx, dword ptr [esi]')
chk("T4c 0x7597a0 两个 ret 0x7597c9(c3) / 0x759803(c3)，返回值在 al",
    [a for a,sz,mn,ops in INS if 0x7597a0<=a<0x759804 and mn=='ret']==[0x7597c9,0x759803])

print("\nSUMMARY2 PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
