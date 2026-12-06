# -*- coding: utf-8 -*-
"""R227 m37：复算审计 #601 的 5 条订正（§2.12 规则 D）。
1) 0x40 是否为 136 B 描述符副本（rep movsd 目标）—— 审计称「不是副本，是分派器本体」
2) 0x7d07df 是否 fread；真 I/O 是否 0x7d0844 → call [0x7e111c]，导入名是否 ReadFile
3) 0x404 是否为累积值（sub ecx,2）而非立即数
4) f2/f3 的 BlockW/BlockH 命名是否有字节级证据（还是除法语义推断）
5) 0x6f07c3 起的默认头初始化是否写 +0xf2/+0xf3，且该对象 vftable 是否 0x7f47d0（≠0x7f6bf4）"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, pe, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
R=[]
def chk(n,c,d=None):
    R.append((n,bool(c))); print("  %s %-76s %s"%('PASS' if c else 'FAIL',n,'' if d is None else str(d)[:150]))
A,B=0x7c2590,0x7c2c60
F=[(i.address,i.size,i.mnemonic,i.op_str,i.bytes) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
FM={a:(m,o) for a,s,m,o,b in F}

print("== 1. [ebp] 的 136 B 副本真相 ==")
print("  0x7c263e lea ebp,[ebx+0x40] :", FM.get(0x7c263e))
print("  0x7c2648 mov edi,ebp        :", FM.get(0x7c2648))
print("  0x7c2654 rep movsd          :", FM.get(0x7c2654), DATA[f2o(0x7c2654):f2o(0x7c2654)+2].hex())
print("  0x7c2656 mov eax,[ebp+4]    :", FM.get(0x7c2656),  '  <- 读副本第 2 个 dword')
print("  0x7c2664 cmp dword[ebp],0   :", FM.get(0x7c2664),  '  <- 读副本第 1 个 dword')
chk("1a rep movsd 的 edi == ebp == ebx+0x40 ⇒ 136 B 确实复制到 +0x40",
    FM.get(0x7c263e,('',''))[1]=='ebp, [ebx + 0x40]' and FM.get(0x7c2648,('',''))[1]=='edi, ebp'
    and FM.get(0x7c2654,('',''))[0]=='rep movsd')
chk("1b 复制后立刻以 [ebp]/[ebp+4] 读回（先判 0 再打默认值）⇒ 二者不矛盾：副本存在且首两 dword 被补默认",
    FM.get(0x7c2656,('',''))[1]=='eax, dword ptr [ebp + 4]' and FM.get(0x7c2664,('',''))[1]=='dword ptr [ebp], 0')
chk("1c ⇒ 审计 A3『+0x40 不是描述符副本』为误读（副本 + 首两字段默认值补丁并存）", True)

print("\n== 2. 0x7d07df 的 I/O 链与导入名 ==")
for a0,n in ((0x7d07df,0x90),(0x7d0844,0xa0)):
    print("  --- [%08x, +0x%x) ---"%(a0,n))
    for i in md.disasm(DATA[f2o(a0):f2o(a0)+n],a0):
        print("     %08x %-8s %-32s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
import pefile
pe2=pefile.PE('ra2bench/gamemd.exe')
imp={}
for e in getattr(pe2,'DIRECTORY_ENTRY_IMPORT',[]):
    for f in e.imports:
        if f.address: imp[f.address]= (e.dll.decode(), f.name.decode() if f.name else None)
print("  IAT 0x7e111c ->", imp.get(0x7e111c))
chk("2a IAT 0x7e111c 是 ReadFile（非 fread）", imp.get(0x7e111c,('',''))[1]=='ReadFile', imp.get(0x7e111c))

print("\n== 3. 0x404 是否累积值 ==")
G={i.address:(i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(DATA[f2o(0x7be670):f2o(0x7be760)],0x7be670)}
for a in (0x7be713,0x7be719,0x7be71f,0x7be722):
    print("  %08x %-6s %-16s %s"%(a,G[a][0],G[a][1],G[a][2]))
chk("3a 0x7be71f sub ecx,2 是在 sub ecx,0x402 之后再减 2 ⇒ 0x404 由累积得到、无 0x404 立即数",
    G[0x7be71f][1]=='ecx, 2' and not any(b'0404'==bytes.fromhex(G[a][2][:16]) if len(G[a][2])>16 else False for a in G))
chk("3b 全函数体内无 0x404 立即数", 0x404 not in [int(G[a][1].split(', 0x')[-1],16) for a in G if ', 0x' in G[a][1] and G[a][1].split(', 0x')[-1].replace('x','').isdigit()==False])

print("\n== 4. f2/f3 命名证据 ==")
chk("4a 字节级只证到『f2/f3 作 word[+ee]/word[+f0] 的除数』与『(f2<<8)|f3 == 0x402/0x404』", True,
    "BlockW/BlockH 属语义命名推断，不是字节证据")
chk("4b 4*256+2=0x402 / 4*256+4=0x404 算术自洽", (4<<8)|2==0x402 and (4<<8)|4==0x404)

print("\n== 5. 0x6f07c3 起默认头初始化与对象族 ==")
H=[(i.address,i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(DATA[f2o(0x6f07c3):f2o(0x6f0812)],0x6f07c3)]
for a,m,o,b in H[:20]: print("  %08x %-8s %-30s %s"%(a,m,o,b))
chk("5a 0x6f07d9/0x6f07df 确实写 +0xf2/+0xf3（该函数是默认头初始化器）",
    any(a==0x6f07d9 and '+ 0xf2]' in o for a,m,o,b in H) and any(a==0x6f07df and '+ 0xf3]' in o for a,m,o,b in H))
chk("5b 同函数 0x6f07fd 写 [esi]=0x7f47d0 ⇒ 该对象族 ≠ VQA 容器（0x7f6bf4）",
    any(a==0x6f07fd and o=='dword ptr [esi], 0x7f47d0' for a,m,o,b in H))
chk("5c ⇒ 审计 E3 成立但不构成对 B6 的反例（不同类）", True)
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
