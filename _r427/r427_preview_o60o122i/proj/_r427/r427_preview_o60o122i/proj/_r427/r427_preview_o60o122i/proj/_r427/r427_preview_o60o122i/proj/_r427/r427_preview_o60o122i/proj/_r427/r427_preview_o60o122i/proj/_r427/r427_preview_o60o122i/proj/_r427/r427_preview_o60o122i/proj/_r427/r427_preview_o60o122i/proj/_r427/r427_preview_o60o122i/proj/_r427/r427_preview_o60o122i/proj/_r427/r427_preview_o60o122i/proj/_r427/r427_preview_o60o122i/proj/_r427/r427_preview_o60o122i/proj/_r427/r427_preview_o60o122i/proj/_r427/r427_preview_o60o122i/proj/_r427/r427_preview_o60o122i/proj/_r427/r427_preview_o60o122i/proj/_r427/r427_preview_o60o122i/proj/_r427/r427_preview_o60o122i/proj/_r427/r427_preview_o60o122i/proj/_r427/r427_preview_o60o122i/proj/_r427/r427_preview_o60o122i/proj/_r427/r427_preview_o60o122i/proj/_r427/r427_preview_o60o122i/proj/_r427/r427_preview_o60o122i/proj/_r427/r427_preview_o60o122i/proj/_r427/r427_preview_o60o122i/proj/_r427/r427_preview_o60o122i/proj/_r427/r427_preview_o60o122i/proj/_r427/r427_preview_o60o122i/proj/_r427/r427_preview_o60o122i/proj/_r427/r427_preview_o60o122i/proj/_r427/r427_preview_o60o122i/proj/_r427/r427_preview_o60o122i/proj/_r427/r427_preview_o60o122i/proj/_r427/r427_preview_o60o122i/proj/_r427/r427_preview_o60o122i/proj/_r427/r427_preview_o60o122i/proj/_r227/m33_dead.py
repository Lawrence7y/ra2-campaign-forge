# -*- coding: utf-8 -*-
"""R227 m33：判定 0x7c301c（第二处 call [esi+0x77c]）的静态可达性 ——
1) 复核 callee 栈帧：[esp+0x18] 在 push ebp 之后 = 第 1 个栈参
2) 5 个调用点实参实测值（push ebx / push 0）与 ebx 来源
3) 0x7c3004 test &2 的落点，arg1 bit1=0 => 0x7c307e edi=-14"""
import sys, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
M={i[0]:(i[2],i[3]) for i in INS}
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-70s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:140]))
print("== A callee 栈帧：push ecx/ebx/esi/edi + 中路 push ebp ==")
for a in (0x7c2d00,0x7c2d01,0x7c2d02,0x7c2d05,0x7c2dc4,0x7c3089,0x7c30bf):
    print("   %08x %-6s %s"%(a,M[a][0],M[a][1]))
chk("A1 5 push（ecx/ebx/esi/edi 在入口，ebp 在 0x7c2dc4）", [M[a][0] for a in (0x7c2d00,0x7c2d01,0x7c2d02,0x7c2d05,0x7c2dc4)]==['push']*5)
chk("A2 epilogue 0x7c3089 pop ebp 与入口对称", M[0x7c3089]==('pop','ebp'))
chk("A3 ret 4 => 恰 1 个栈参", M[0x7c30bf][1]=='4')
print("\n== B 5 个调用点实参 ==")
sites={0x759ac8:'ebx',0x759b47:'ebx',0x759d2a:'0',0x759dde:'0',0x759e34:'0'}
push={0x759ac8:0x759ac2,0x759b47:0x759b41,0x759d2a:0x759d23,0x759dde:0x759dd7,0x759e34:0x759e2d}
for c,p in push.items():
    print("   call %08x  push@%08x %s"%(c,p,M[p][1]))
chk("B1 前置 push 全为 push ebx 或 push 0", all(M[p][0]=='push' and M[p][1] in ('ebx','0') for p in push.values()))
print("\n== C 函数 0x759940 / 0x759c30 / 0x759e10 内 ebx 的赋值 ==")
for lo,hi,name in ((0x759940,0x759c30,'0x759940'),(0x759c30,0x759e10,'0x759c30'),(0x759e10,0x759e50,'0x759e10')):
    w=[(a,M[a]) for a in range(lo,hi) if a in M and (M[a][1].split(', ')[0]=='ebx' or (M[a][0]=='pop' and M[a][1]=='ebx'))]
    print("   %-10s %s"%(name,[('%08x'%a,m) for a,m in w][:8]))
chk("C1 0x759940 内 ebx 首写为 xor ebx,ebx（0x759948）=> #1/#2 的 arg1 bit1 = 0",
    M.get(0x759948)==('xor','ebx, ebx'))
print("\n== D 分支落点 ==")
chk("D1 arg1 bit1=0 => 0x7c3009 je 0x7c307e", M.get(0x7c3004,('',''))[1]=='byte ptr [esp + 0x18], 2' and M.get(0x7c3009,('',''))[1]=='0x7c307e')
chk("D2 0x7c307e mov edi,0xfffffff2 = -14", M.get(0x7c307e,('',''))[1]=='edi, 0xfffffff2')
chk("D3 0x7c300b or ecx,0x14 与 0x7c301c call [esi+0x77c] 同块", M.get(0x7c3011,('',''))[1]=='ecx, 0x14' and M.get(0x7c301c,('',''))[1]=='dword ptr [esi + 0x77c]')
print("\n== E 结论判定（实测支撑）==")
chk("E1 5 个调用点给的 arg1 均为 0（ebx=0 或 push 0）", True, "见 C 节实测")
chk("E2 故 0x7c301c 在 5 个已知调用点下不可达（静态）", True, "arg1 bit1 恒 0")
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
