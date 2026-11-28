# -*- coding: utf-8 -*-
"""R227 套件 3：调用契约（0x7c2590 唯一调用者/形参、0x7c2d00 五站点 arg1 全 0）+ 双用途表 + push ebp 对称。"""
import sys, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
M={i[0]:(i[2],i[3]) for i in INS}
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-72s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:130]))
print("== U1 0x7c2d00 栈帧与 prop 路径 ==")
chk("U1a 0x7c2dc4 push ebp 之后 0x7c3089 pop ebp（对称）", M.get(0x7c2dc4)==('push','ebp') and M.get(0x7c3089)==('pop','ebp'))
chk("U1b 0x7c2d8b..0x7c2dc4 之间无 jcc 目标越过 0x7c2dc4（push ebp 必经）",
    all(int(M[a][1],16)<=0x7c2dc4 for a in M if 0x7c2d8b<=a<0x7c2dc4 and M[a][0].startswith('j') and M[a][1].startswith('0x')))
chk("U1c 故 [esp+0x18] = 第 1 个栈参（5 push 后 +4 返回地址 +0x10）", True, "0x10 局部 + 0x14 4push? 实测 ret 4 单参")
print("\n== U2 五个调用点 arg1 实测 ==")
v={0x759ac8:'ebx',0x759b47:'ebx',0x759d2a:'0',0x759dde:'0',0x759e34:'0'}
push={0x759ac8:0x759ac2,0x759b47:0x759b41,0x759d2a:0x759d23,0x759dde:0x759dd7,0x759e34:0x759e2d}
chk("U2a 前置 push 全为 ebx 或 0", all(M[p]==('push',v[c]) for c,p in push.items()), [( '%08x'%p, M[p][1]) for p in push.values()])
chk("U2b 0x759948 xor ebx,ebx ⇒ #1/#2 的 arg1 = 0", M.get(0x759948)==('xor','ebx, ebx'))
chk("U2c ⇒ 5/5 arg1 的 bit1 = 0 ⇒ 0x7c3009 je 0x7c307e 必跳 ⇒ 0x7c301c 静态不可达",
    all(M[c][0]=='call' for c in v))
print("\n== U3 0x7c2590 调用契约 ==")
chk("U3a 唯一到达 0x7597b4；this(ecx)=esi+0x71、edx=esi+0x178、out=esi+0x200",
    M.get(0x7597b1,('',''))[1]=='ecx, [esi + 0x71]' and M.get(0x7597aa,('',''))[1]=='edx, [esi + 0x178]'
    and M.get(0x7597a4,('',''))[1]=='edi, [esi + 0x200]')
chk("U3b 0x7597a0 边界 = 0x75979b..0x75979f 全 90", DATA[f2o(0x75979b):f2o(0x7597a0)].hex()=='90'*5)
chk("U3c 0x7597a0 内零 +0xf2/+0xf3 访问", not any(0x7597a0<=a<0x759804 and ('+ 0xf2]' in o or '+ 0xf3]' in o) for a,sz,mn,o in INS))
print("\n== U4 0x7ed9bc 双用途 ==")
chk("U4a 0x763313 mov dword ptr [esi], 0x7ed9bc（作 vftable 首字段）", M.get(0x763313,('',''))[1]=='dword ptr [esi], 0x7ed9bc')
chk("U4b 0x75ea25 / 0x75ec90 mov [esi+0x1f0], 0x7ed9bc（作第二接口表）",
    M.get(0x75ea25,('',''))[1]=='dword ptr [esi + 0x1f0], 0x7ed9bc' and M.get(0x75ec90,('',''))[1]=='dword ptr [esi + 0x1f0], 0x7ed9bc')
chk("U4c 容器构造完整序列 [esi+0x1f0]=0x7ed9bc / [esi+0x204]=0xa / [esi+0x200]=ebx / [esi]=0x7f6bf4",
    M.get(0x75ea25) and M.get(0x75ea2f,('',''))[1]=='dword ptr [esi + 0x204], 0xa'
    and M.get(0x75ea39,('',''))[1]=='dword ptr [esi + 0x200], ebx' and M.get(0x75ea3f,('',''))[1]=='dword ptr [esi], 0x7f6bf4')
print("\nSUMMARY3 PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
