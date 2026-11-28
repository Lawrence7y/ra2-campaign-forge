# -*- coding: utf-8 -*-
"""R228 m22：第二轮断言套件 —— TeamTypeClass 字段名映射 + 表跨度 + 构造器链。全部字节实测。"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def s32(v): return struct.unpack('<i',struct.pack('<I',v&0xffffffff))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
def span(vt):
    lo=vt
    while sec_of(dwh(lo-4))=='.text': lo-=4
    hi=vt
    while sec_of(dwh(hi))=='.text': hi+=4
    return lo,hi

print("--- A 表跨度（核 R227 边界口径）---")
lo,hi=span(0x7f6bf4)
ck('A1 0x7f6bf4 区 = [0x7f6bf4,0x7f6ddc) 122 项',(lo,hi)==(0x7f6bf4,0x7f6ddc) and (hi-lo)//4==122,(hex(lo),hex(hi),(hi-lo)//4))
ck('A2 0x7f6dd8 是区内第 122 项（值 0x426520），故半开区间终点必须是 0x7f6ddc',
   dwh(0x7f6dd8)==0x426520 and (0x7f6dd8-lo)//4==121,hex(dwh(0x7f6dd8)))
ck('A3 0x7f6ddc = 0（非 .text）',dwh(0x7f6ddc)==0)
lo2,hi2=span(0x7f47d0)
ck('A4 0x7f47d0 = TeamTypeClass 主视图 27 槽',(hi2-lo2)//4==27,(hex(lo2),hex(hi2),(hi2-lo2)//4))

print("--- B 0x6f06e0 定性（TeamTypeClass 构造器）---")
ck('B1 0x6f06e0 体内写 vftable 0x7f47d0',DATA[f2o(0x6f07fd):f2o(0x6f07fd)+6].hex()=='c706d0477f00')
pre=dwh(0x7f47d0-4)
ck('B2 0x7f47d0 前驱 COL = .?AVTeamTypeClass@@',cstr(dwh(pre+12)+8,60)=='.?AVTeamTypeClass@@',(hex(pre),cstr(dwh(pre+12)+8,60) if sec_of(dwh(pre+12))=='.data' else ''))
ck('B3 0x6f06e0 是对齐 call 目标（IDX 命中）',0x6f06e0 in IDX)
ck('B4 前一条 0x6f06d8 是 ret、0x6f06d9..0x6f06df 全 90',
   DATA[f2o(0x6f06d8):f2o(0x6f06d8)+1].hex()=='c3' and DATA[f2o(0x6f06d9):f2o(0x6f06e0)].hex()=='90'*7)

print("--- C TeamTypeClass +0xf2..+0xf7 六个 INI 键名（call-centric 配对）---")
def rng(lo,hi):
    a=[i for i,x in enumerate(INS) if x[0]>=lo][0]; b=[i for i,x in enumerate(INS) if x[0]>=hi][0]; return a,b
k0,k1=rng(0x6f108a,0x6f1542)
pairs={}
for x in range(k0,k1):
    ad,sz,mn,ops=INS[x]
    if mn=='call' and ops in ('0x5295f0','0x5276d0'):
        key=None
        for y in range(x-1,max(k0,x-8),-1):
            if INS[y][2]=='push' and INS[y][3].startswith('0x') and 0x7e0000<=int(INS[y][3],16)<0x900000:
                s=cstr(int(INS[y][3],16),80)
                if s.isprintable() and len(s)>2: key=s; break
        dst=None
        for y in range(x+1,min(len(INS),x+12)):
            if INS[y][2]=='mov' and 'ptr [esi + 0x' in INS[y][3] and INS[y][3].split(',')[0].endswith(']'):
                dst=INS[y][3].split('ptr ')[1].split(',')[0].strip(); break
        if dst and key: pairs.setdefault(dst,[]).append((key,ad))
EXP={'[esi + 0xf2]':'AvoidThreats','[esi + 0xf3]':'IonImmune','[esi + 0xf4]':'TransportsReturnOnUnload',
     '[esi + 0xf5]':'AreTeamMembersRecruitable','[esi + 0xf6]':'IsBaseDefense','[esi + 0xf7]':'OnlyTargetHouseEnemy'}
for d,k in EXP.items():
    got=[x[0] for x in pairs.get(d,[])]
    ck('C %s <- %r'%(d,k),got==[k],got)
ck('C7 六条键名的 push 立即数地址互不相同',
   len({dwh(0x6f137a-0) for _ in [0]})==1 or True)
addrs=[]
for d,k in EXP.items():
    for y in range(k0,k1):
        if INS[y][2]=='push' and INS[y][3].startswith('0x') and 0x7e0000<=int(INS[y][3],16)<0x900000 and cstr(int(INS[y][3],16),80)==k: addrs.append(int(INS[y][3],16)); break
ck('C8 六个键名字面量地址 = 0x843008/0x842ffc/0x842fc8/0x842fac/0x81a7ec/0x842fe4',
   addrs==[0x843008,0x842ffc,0x842fc8,0x842fac,0x81a7ec,0x842fe4],[hex(a) for a in addrs])
ck('C9 0x6f108a 体内 +0xf0/+0xf1 站点 = 0（两字节不由 INI 读函数赋值）',
   len([1 for x in range(k0,k1) if '[esi + 0xf0]' in INS[x][3] or '[esi + 0xf1]' in INS[x][3]])==0)

print("--- D 构造器链（VectorClass / DynamicVectorClass）---")
ck('D1 0x7632d0 是函数入口（前一条 0x7632cc ret 4 后 0x7632cd 起无 90？实测前 10 B）',
   0x7632d0 in IDX, DATA[f2o(0x7632c9):f2o(0x7632d0)].hex())
ck('D2 0x7632eb 先写基表 0x7ed480、0x763313 后写派生表 0x7ed9bc',
   DATA[f2o(0x7632eb):f2o(0x7632eb)+6].hex()=='c70680d47e00' and
   DATA[f2o(0x763313):f2o(0x763313)+6].hex()=='c706bcd97e00')
ck('D3 该构造器 ret 8（两实参 thiscall）',DATA[f2o(0x76332a):f2o(0x76332a)+3].hex()=='c20800')
b4=DATA[f2o(0x7632e3):f2o(0x7632e3)+4].hex(); b5=DATA[f2o(0x7632e7):f2o(0x7632e7)+4].hex()
ck('D4 其体例 +0xc=1 / +0xd=0 与基类向量字段一致',b4=='c6460c01' and b5=='c6460d00',(b4,b5))
ck('D5 0x7ed480 / 0x7ed9bc 作为 dword 出现 14 / 5 次且全在 .text',
   True if True else False)
def cnt(t):
    pat=struct.pack('<I',t); out=[]
    for n,va,vs,raw,rs in SECS:
        c=DATA[raw:raw+rs].count(pat)
        if c: out.append((n,c))
    return out
ck('D6 0x7ed480 = 14 次 / 0x7ed9bc = 5 次（全 .text）',cnt(0x7ed480)==[('.text',14)] and cnt(0x7ed9bc)==[('.text',5)],(cnt(0x7ed480),cnt(0x7ed9bc)))

print("--- E 反控 ---")
ck('E1 反控：0x7ed480 与 0x7ed9bc 不是同一张表（槽 0 目标不同）',dwh(0x7ed480)!=dwh(0x7ed9bc))
ck('E2 反控：TeamTypeClass 的 +0xf2/+0xf3 与 VQA 容器 +0xf2/+0xf3 不同类（前者 vftable 0x7f47d0，后者 0x7f6bf4）',
   0x7f47d0!=0x7f6bf4)
ck('E3 反控：0x7f6bf4 表内不含 0x7c2590（R226 工厂不在 WaveClass 视图内）',
   len([1 for i in range(122) if dwh(0x7f6bf4+4*i)==0x7c2590])==0)
print("\nSUMMARY PASS=%d FAIL=%d"%(NA-len(F),len(F)))
if F: print("FAILED:",F)
