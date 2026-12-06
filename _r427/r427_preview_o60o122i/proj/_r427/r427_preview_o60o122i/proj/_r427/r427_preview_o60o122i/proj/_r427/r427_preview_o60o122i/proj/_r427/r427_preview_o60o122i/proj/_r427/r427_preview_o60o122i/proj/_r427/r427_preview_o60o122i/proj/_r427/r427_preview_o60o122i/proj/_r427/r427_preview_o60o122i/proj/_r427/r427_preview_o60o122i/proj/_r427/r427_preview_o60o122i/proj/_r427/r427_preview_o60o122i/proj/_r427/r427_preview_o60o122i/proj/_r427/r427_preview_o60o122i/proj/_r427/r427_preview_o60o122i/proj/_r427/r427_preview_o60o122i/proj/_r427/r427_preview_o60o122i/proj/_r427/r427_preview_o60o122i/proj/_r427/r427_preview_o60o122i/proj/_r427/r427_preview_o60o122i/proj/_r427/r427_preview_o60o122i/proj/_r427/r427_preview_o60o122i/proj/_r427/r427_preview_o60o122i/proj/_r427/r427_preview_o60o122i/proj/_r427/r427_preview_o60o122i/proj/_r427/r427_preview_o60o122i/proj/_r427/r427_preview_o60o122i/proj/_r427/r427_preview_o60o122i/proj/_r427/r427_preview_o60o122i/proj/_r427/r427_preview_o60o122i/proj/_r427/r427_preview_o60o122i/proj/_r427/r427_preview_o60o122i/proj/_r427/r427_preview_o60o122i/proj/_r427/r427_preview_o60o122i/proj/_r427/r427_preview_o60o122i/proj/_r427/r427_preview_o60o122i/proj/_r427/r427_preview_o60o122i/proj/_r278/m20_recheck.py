# R278 m20：复算审计员 2 条订正（P1 函数真实边界 / P3 0x4e1450 vs 0x4e1460 差异）
import pefile, struct, capstone
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
P=[];F=[]
def ck(n,c,x=''):
    (P if c else F).append(n); print(('PASS ' if c else 'FAIL ')+n+('  '+x if x else ''))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def body(ent,limit=0x400):
    out=[];a=ent
    while a<ent+limit:
        o=va2off(a); got=False
        for addr,size,mn,ops in md.disasm_lite(raw[o:o+16],a):
            out.append((addr,mn,ops)); a=addr+size; got=True; break
        if not got: break
    return out
# P1 订正：0x6d04f0 的 ret 4 在 0x6d053a，循环在 0x6d05cc -> 该函数不得在 0x6d053a 终结
b=body(0x6d04f0)
rets=[(hex(a),mn,ops) for a,mn,ops in b if mn in ('ret','retf')]
ck('0x6d04f0 体内 ret 家族站点 >= 3（多条 ret 4，非单出口）', len(rets)>=3, str(rets[:6]))
ck('0x6d04f0 循环 0x6d05cc 位于首个 ret 4 (0x6d053a) 之后',
   any(a>=0x6d053a for a,mn,ops in b if a==0x6d05cc) and 0x6d05cc>0x6d053a)
ck('0x6d04f0 真实函数延伸至 0x6d067c（最后一条 ret 4 在 0x6d0679）',
   any(a==0x6d0679 and mn=='ret' for a,mn,ops in b), '')
ck('0x6d04f0 之后紧跟 0x6d0680 分发器（nop 填充 0x6d067c..0x6d0680）',
   rd(0x6d067c,4)==bytes.fromhex('90909090') and rd(0x6d0680,1)==bytes.fromhex('53'))
# 正控：0x6d04a0 / 0x6d04d0 单出口
for ent,end in ((0x6d04a0,0x6d04c5),(0x6d04d0,0x6d04ee)):
    bb=body(ent,0x100)
    rs=[a for a,mn,ops in bb if mn in ('ret','retf')]
    ck('%s 单 ret 于 %s'%(hex(ent),hex(end)), len(rs)==1 and rs[0]==end, str([hex(x) for x in rs]))
# P3 订正：0x4e1450 vs 0x4e1460 差异不只前缀
a1=rd(0x4e1450,13); a2=rd(0x4e1460,13)
ck('0x4e1450 长 13 字节', len(a1)==13, a1.hex())
ck('0x4e1460 长 13 字节', len(a2)==13, a2.hex())
ck('两者长度相同（非「只差前缀」）', len(a1)==len(a2))
ck('两者前 13 字节不等（指令顺序与编码均不同）', a1!=a2)
ck('0x4e1450 置 +0x1e=0', rd(0x4e1452,4)==bytes.fromhex('c6411e00'))
ck('0x4e1460 置 +0x1e=1', rd(0x4e1462,3)==bytes.fromhex('88411e') and a2[0:2]==bytes.fromhex('b001'))
ck('0x4e1450 +0x1c 用 imm8 形式 (c6411c01)', rd(0x4e1456,4)==bytes.fromhex('c6411c01'))
ck('0x4e1460 +0x1c 用 reg8 形式 (88411c)', rd(0x4e1465,3)==bytes.fromhex('88411c'))
ck('两者均尾转 [eax+0x54]', rd(0x4e145a,3)==bytes.fromhex('ff6054') and rd(0x4e146a,3)==bytes.fromhex('ff6054'))
print()
print('TOTAL PASS=%d FAIL=%d'%(len(P),len(F)))
if F: print('FAILED:',F)
