# -*- coding: utf-8 -*-
"""R227 m32：0x7c2d00 的唯一栈形参 [esp+0x18] 在 5 个调用点上的实测取值（push ebx / push 0），
并据此判定 0x7c301c（第二处 call [esi+0x77c]）的静态可达性。
另核 0x7c2d00 是否以 dword 形式出现于任何节（排除间接调用）。"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1, SECS
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
def idx(a):
    k=bisect.bisect_left(ADDR,a); return k if k<len(ADDR) and ADDR[k]==a else -1
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-72s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:140]))
print("== A 5 个调用点的栈实参 ==")
for a0,tag in ((0x759ac8,'#1'),(0x759b47,'#2'),(0x759d2a,'#3'),(0x759dde,'#4'),(0x759e34,'#5')):
    k=idx(a0)
    # 向前找最近一条 push（跳过 mov edx / mov ecx）
    prev=[INS[j] for j in range(max(0,k-4),k)]
    print("  %s call %08x  前置: %s"%(tag,a0,[ ( '%08x'%p[0], p[2], p[3]) for p in prev]))
print("\n== B ebx 在 0x759a00..0x759b50 的赋值（#1/#2 的 push ebx）==")
for a,sz,mn,ops in INS:
    if 0x759940<=a<0x759b50 and (ops.split(', ')[0]=='ebx' or (mn=='pop' and ops=='ebx') or (mn=='push' and ops=='ebx')):
        print("  %08x %-8s %-30s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== C 0x7c2d00 作为 dword 在所有节的原始字节出现次数 ==")
import re
pat=struct.pack('<I',0x7c2d00)
tot=0
for n,va,vs,raw,rs in SECS:
    blob=DATA[raw:raw+rs]
    c=blob.count(pat); tot+=c
    print("   %-8s %d"%(n,c))
print("   合计 %d"%tot)
chk("C1 0x7c2d00 全文件 dword 出现 0 次（无间接调用/表项）", tot==0, tot)
print("\n== D [esp+0x18] 的两处判据 ==")
M={i[0]:(i[2],i[3]) for i in INS}
chk("D1 0x7c2ef1 mov al,[esp+0x18] + 0x7c2ef5 test al,1 + 0x7c2ef7 je 0x7c2f03",
    M.get(0x7c2ef1,('',''))[1]=='al, byte ptr [esp + 0x18]' and M.get(0x7c2ef5,('',''))[1]=='al, 1')
chk("D2 0x7c3004 test byte ptr [esp+0x18],2 + 0x7c3009 je 0x7c307e",
    M.get(0x7c3004,('',''))[1]=='byte ptr [esp + 0x18], 2' and M.get(0x7c3009,('',''))[1]=='0x7c307e')
chk("D3 0x7c307e mov edi,0xfffffff2（-14）后 jmp 0x7c3083 epilogue",
    M.get(0x7c307e,('',''))[1]=='edi, 0xfffffff2' and M.get(0x7c307c,('',''))[1]=='0x7c3083')
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
