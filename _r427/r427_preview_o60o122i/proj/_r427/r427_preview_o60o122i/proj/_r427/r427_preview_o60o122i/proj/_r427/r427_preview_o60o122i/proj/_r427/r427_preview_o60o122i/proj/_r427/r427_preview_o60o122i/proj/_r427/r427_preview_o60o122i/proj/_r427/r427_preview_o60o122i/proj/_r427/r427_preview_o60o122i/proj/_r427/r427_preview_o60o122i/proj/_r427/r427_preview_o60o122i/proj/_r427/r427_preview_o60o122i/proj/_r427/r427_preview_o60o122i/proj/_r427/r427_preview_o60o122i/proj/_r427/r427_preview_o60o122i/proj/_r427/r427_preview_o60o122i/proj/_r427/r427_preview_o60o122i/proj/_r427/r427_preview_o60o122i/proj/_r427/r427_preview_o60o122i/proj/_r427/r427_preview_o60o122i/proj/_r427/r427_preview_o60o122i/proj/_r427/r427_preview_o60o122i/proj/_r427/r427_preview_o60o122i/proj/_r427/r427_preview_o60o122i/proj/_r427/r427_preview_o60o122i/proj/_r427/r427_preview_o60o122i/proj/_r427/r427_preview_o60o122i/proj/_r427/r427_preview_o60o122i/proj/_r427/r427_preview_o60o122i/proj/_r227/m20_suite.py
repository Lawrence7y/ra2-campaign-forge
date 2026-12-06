# -*- coding: utf-8 -*-
"""R227 断言套件：VQA VQHD 头字段语义闭合（BlockW/BlockH 来自文件）+ 宏块网格算 +
槽对选择键 = (BlockW<<8)|BlockH + 0x408095 真起点订正。
全部断言基于 capstone 从 .text 基址 0x401000 的 skipdata 线性扫描（一次构建，复用）。"""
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
def chk(name,cond,detail=None):
    R.append((name,bool(cond),detail))
    print("  %s %-64s %s"%('PASS' if cond else 'FAIL',name,'' if detail is None else str(detail)[:150]))

print("== S0 源校验 ==")
import hashlib
sha=hashlib.sha256(open('ra2bench/gamemd.exe','rb').read()).hexdigest()
chk("S0a gamemd.exe sha256 与前轮一致", sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha[:16])
chk("S0b .text 指令数 1392592", len(INS)==1392592, len(INS))
chk("S0c .text VA 跨度 [401000,7e038d) 4060045 B", (TEXT_VA0,TEXT_VA1)==(0x401000,0x7e038d), (hex(TEXT_VA0),hex(TEXT_VA1)))

print("\n== S1 obj+0xf2 / obj+0xf3 指令对齐全站点 ==")
import re
def sites(off):
    out=[]
    rx=re.compile(r'\[(eax|ebx|ecx|edx|esi|edi|ebp) \+ 0x%x\]'%off)
    for a,sz,mn,ops in INS:
        if rx.search(ops): out.append((a,mn,ops,ops.split(', ')[0]))
    return out
S2=sites(0xf2); S3=sites(0xf3)
chk("S1a +0xf2 站点 10 处", len(S2)==10, ['%08x'%x[0] for x in S2])
chk("S1b +0xf3 站点 10 处", len(S3)==10, ['%08x'%x[0] for x in S3])
W2=[x for x in S2 if x[3].startswith('byte ptr')]
W3=[x for x in S3 if x[3].startswith('byte ptr')]
chk("S1c +0xf2 写恰 2 处 = 0x6f07d9 / 0x6f138b", [x[0] for x in W2]==[0x6f07d9,0x6f138b], ['%08x'%x[0] for x in W2])
chk("S1d +0xf3 写恰 3 处 = 0x408095 / 0x6f07df / 0x6f13ab", [x[0] for x in W3]==[0x408095,0x6f07df,0x6f13ab], ['%08x'%x[0] for x in W3])
chk("S1e 0x408095 在指令起点集合内（R226『口径不一』订正）", idx(0x408095)>=0)
chk("S1f 0x408095 字节 c686f300000000 = mov byte[esi+0xf3],0",
    DATA[f2o(0x408095):f2o(0x408095)+7].hex()=='c686f300000000')
chk("S1g 0x408095 所在函数入口 0x408080（前一为 0x408076 c3 + 9×90）",
    DATA[f2o(0x408076):f2o(0x408080)].hex()=='c3'+'90'*9 and M.get(0x408080,(None,))[1]=='esi')

print("\n== S2 工厂 0x7c2590 体内对 obj+0xee..0xf3 的写点 = 0（f2/f3 非代码写） ==")
A,B=0x7c2590,0x7c2c60
FA=[(i.address,i.size,i.mnemonic,i.op_str) for i in md.disasm(DATA[f2o(A):f2o(B)],A)]
w_ebx=[]
for a,s,m,o in FA:
    if ', ' not in o: continue
    dst=o.split(', ')[0]
    mm=re.match(r'(byte|word|dword) ptr \[ebx(?: \+ (0x[0-9a-f]+))?\]$',dst)
    if mm and m not in ('cmp','test'):
        w_ebx.append((a,int(mm.group(2),16) if mm.group(2) else 0,o))
chk("S2a 工厂内 ebx 基址写 17 个偏移、最大 0x7bc", len(w_ebx)==21 and max(x[1] for x in w_ebx)==0x7bc, (len(w_ebx), hex(max(x[1] for x in w_ebx))))
chk("S2b 其中 +0xee/+0xf0/+0xf2/+0xf3 写点全 0",
    all(not any(x[1]==t for x in w_ebx) for t in (0xee,0xf0,0xf2,0xf3)))
chk("S2c 工厂内 lea reg,[ebx+N] 恰 4 条 = 40/c8/e8/7d0",
    [ (a,o) for a,s,m,o in FA if m=='lea' and '[ebx + 0x' in o ] and
    sorted(int(o.split('[ebx + ')[1].rstrip(']'),16) for a,s,m,o in FA if m=='lea' and '[ebx + 0x' in o)==[0x40,0xc8,0xe8,0x7d0])

print("\n== S3 VQHD 42 字节头读入 obj+0xe8（分派器 selector 5 → 表[4] = 0x7bf289 → fread 0x7d07df） ==")
chk("S3a 0x7c2803 cmp edx,0x2a（VQHD 长度 42）", M.get(0x7c2803,('',''))[1]=='edx, 0x2a')
chk("S3b 0x7c280c lea esi,[ebx+0xe8]", M.get(0x7c280c,('',''))[1]=='esi, [ebx + 0xe8]')
chk("S3c 0x7c2813 push esi / 0x7c2814 push 5 / 0x7c2817 call dword[ebp]（ebp=ebx+0x40 描述符）",
    M.get(0x7c2814,('',''))[1]=='5' and M.get(0x7c2817,('',''))[1]=='dword ptr [ebp]')
tab=[struct.unpack('<I',DATA[f2o(0x7bf374)+4*k:f2o(0x7bf374)+4*k+4])[0] for k in range(9)]
chk("S3d 分派器表 selector5 → idx4 = 0x7bf289", tab[4]==0x7bf289, ['%08x'%t for t in tab])
chk("S3e 0x7bf289 体内 call 0x7d07df（fread，3 实参）",
    any(m=='call' and o=='0x7d07df' for a,s,m,o in [(i.address,i.size,i.mnemonic,i.op_str) for i in md.disasm(DATA[f2o(0x7bf289):f2o(0x7bf2a8)],0x7bf289)]))

print("\n== S4 VQHD → 对象字段映射 12/12（op_str 精确比对） ==")
M16={i.address:(i.mnemonic,i.op_str) for i in md.disasm(DATA[f2o(A):f2o(B)],A)}
exp=[(0x7c2825,'mov','dx, word ptr [esi]'),(0x7c2828,'mov','word ptr [ebx], dx'),
     (0x7c282b,'mov','ax, word ptr [esi + 4]'),(0x7c282f,'mov','dword ptr [ebx + 0x10], eax'),
     (0x7c2832,'mov','cx, word ptr [esi + 6]'),(0x7c2836,'mov','word ptr [ebx + 2], cx'),
     (0x7c283a,'mov','dx, word ptr [esi + 8]'),(0x7c283e,'mov','word ptr [ebx + 4], dx'),
     (0x7c2842,'movzx','ax, byte ptr [esi + 0x20]'),(0x7c2847,'mov','word ptr [ebx + 0xc], ax'),
     (0x7c284b,'movzx','cx, byte ptr [esi + 0xc]'),(0x7c2850,'mov','word ptr [ebx + 0xe], cx')]
bad=[(a,M16.get(a)) for a,m,o in exp if M16.get(a)!=(m,o)]
chk("S4a 12 条字段搬移全命中", not bad, bad)
chk("S4b hdr+0x0A → obj+0xf2、hdr+0x0B → obj+0xf3（0xe8+0x0a / 0xe8+0x0b）",
    0xe8+0x0a==0xf2 and 0xe8+0x0b==0xf3)

print("\n== S5 0x7be670 宏块网格算：Width/BlockW、Height/BlockH、乘积 ==")
G={i.address:(i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(DATA[f2o(0x7be670):f2o(0x7be760)],0x7be670)}
chk("S5a 0x7be677 mov ax,word[esi+0xee]（=VQHD+0x06）", G[0x7be677][1]=='ax, word ptr [esi + 0xee]')
chk("S5b 0x7be67e mov cl,byte[esi+0xf2] + 0x7be684 cdq + 0x7be685 idiv ecx",
    G[0x7be67e][1]=='cl, byte ptr [esi + 0xf2]' and G[0x7be684][0]=='cdq' and G[0x7be685][1]=='ecx')
chk("S5c 0x7be689 商存 [esi+0x6c4]", G[0x7be689][1]=='dword ptr [esi + 0x6c4], eax')
chk("S5d 0x7be697 mov ax,word[esi+0xf0]（=VQHD+0x08）+ 0x7be68f mov cl,byte[esi+0xf3] + 0x7be69f idiv ecx",
    G[0x7be697][1]=='ax, word ptr [esi + 0xf0]' and G[0x7be68f][1]=='cl, byte ptr [esi + 0xf3]' and G[0x7be69f][1]=='ecx')
chk("S5e 商存 [esi+0x6c8]、积存 [esi+0x6cc]",
    G[0x7be6ac][1]=='dword ptr [esi + 0x6c8], eax' and G[0x7be6b2][1]=='dword ptr [esi + 0x6cc], edx')
chk("S5f idiv 前无零值检查（0x7be67e..0x7be685 之间无 cmp/test 除数）",
    not any(G[a][0] in ('cmp','test') for a in range(0x7be67f,0x7be685) if a in G))

print("\n== S6 槽对选择键 = (byte[+0xf2]<<8)|byte[+0xf3]，判 0x402 / 0x404 ==")
chk("S6a 0x7be6b8 mov ch,byte[esi+0xf2]（高字节）", G[0x7be6b8][1]=='ch, byte ptr [esi + 0xf2]')
chk("S6b 0x7be6c3 mov cl,byte[esi+0xf3]（低字节）", G[0x7be6c3][1]=='cl, byte ptr [esi + 0xf3]')
chk("S6c 0x7be713 sub ecx,0x402", G[0x7be713][1]=='ecx, 0x402')
chk("S6d 0x7be719 je 0x7be7d0（键==0x402=BlockW 4 / BlockH 2）", G[0x7be719][0]=='je' and G[0x7be719][1]=='0x7be7d0')
chk("S6e 0x7be71f sub ecx,2 + 0x7be722 jne 0x7be82a（键==0x404=4x4）",
    G[0x7be71f][1]=='ecx, 2' and G[0x7be722][1]=='0x7be82a')

print("\n== S7 工厂唯一调用点 0x7597b4（函数 0x7597a0）+ 实参 ==")
F=[(a,mn,ops) for a,sz,mn,ops in INS if mn in ('call','jmp') and ops=='0x7c2590']
chk("S7a 全 .text 对齐到达 0x7c2590 恰 1 处 = 0x7597b4", [x[0] for x in F]==[0x7597b4], ['%08x'%x[0] for x in F])
chk("S7b 0x7597a0 边界：0x75979b..0x75979f 5×90", DATA[f2o(0x75979b):f2o(0x7597a0)].hex()=='9090909090')
chk("S7c 实参：ecx=esi+0x71(path) / edx=esi+0x178(desc) / push edi=esi+0x200(out)",
    M.get(0x7597b1,('',''))[1]=='ecx, [esi + 0x71]' and M.get(0x7597aa,('',''))[1]=='edx, [esi + 0x178]' and M.get(0x7597a4,('',''))[1]=='edi, [esi + 0x200]')
C=[a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7597a0']
chk("S7d 0x7597a0 唯一调用点 0x5bfbf9", C==[0x5bfbf9], ['%08x'%x for x in C])

print("\n== S8 反控 ==")
chk("S8a 0x7be670 调用点恰 1 处 0x7c2bff",
    [a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7be670']==[0x7c2bff])
chk("S8b 0x7c2d00 到达 5 处（R226 结论保持）",
    [a for a,sz,mn,ops in INS if mn=='call' and ops=='0x7c2d00']==[0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34])
chk("S8c 0x6f07d9 的字节 889ef2000000 = mov byte[esi+0xf2],bl 且在指令起点",
    DATA[f2o(0x6f07d9):f2o(0x6f07d9)+6].hex()=='889ef2000000' and idx(0x6f07d9)>=0)
chk("S8d 0x6f07fd 写 vftable 0x7f47d0（与 VQA 对象 0x7f6bf4 不同族）",
    M.get(0x6f07fd,('',''))[1]=='dword ptr [esi], 0x7f47d0')
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
