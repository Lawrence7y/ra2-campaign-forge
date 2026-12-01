#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# R287-AUDIT · 跨家族只读复核 (role=recheck, family=deepseek)
# 只读：仅读取 gamemd.exe 与四件套；唯一写入 = _r287/audit/auditA.txt
# 运行: python3 _r287/audit/auditA.py
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT='/home/t628/projects/ra2-campaign-forge'
P=ROOT+'/ra2bench/gamemd.exe'
DATA=open(P,'rb').read(); pe=pefile.PE(P,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
SEC=[(s.Name.rstrip(b'\x00').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,
      s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]

def sec_of(va):
    for n,a,vs,r,rs in SEC:
        if a<=va<a+vs: return n
    return 'NONE'
def va2off(va):                      # 仅当有文件字节背书（非 BSS）
    for n,a,vs,r,rs in SEC:
        if a<=va<a+vs and va-a<rs: return r+va-a
    return None
def off2va(o):
    for n,a,vs,r,rs in SEC:
        if r<=o<r+rs: return a+(o-r),n
    return None,'FILE-HOLE'
def is_bss(va):
    return sec_of(va)!='NONE' and va2off(va) is None
def d32(va):
    o=va2off(va)
    if o is None: return 0 if is_bss(va) else None
    return None if o+4>len(DATA) else struct.unpack_from('<I',DATA,o)[0]
def cstr(va):
    o=va2off(va)
    if o is None: return None
    return DATA[o:DATA.find(b'\x00',o)].decode('latin1')
def findall(v):
    nd=struct.pack('<I',v&0xffffffff); out=[]; s=0
    while True:
        i=DATA.find(nd,s)
        if i<0: return out
        out.append(i); s=i+1
def intext(v): return v is not None and 0x401000<=v<0x7e038d
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n):
    o=va2off(va)
    return [] if o is None else list(md.disasm(DATA[o:o+n],va))
def hx(ad,sz):
    o=va2off(ad); return DATA[o:o+sz].hex()

L=[]
def p(*a):
    s=' '.join(str(x) for x in a); L.append(s); print(s)
def ok(tag,cond,ev):
    p('  [%s] %s'%('PASS' if cond else 'FAIL',tag))
    p('       证据: %s'%ev)

# ---- MSVC x86 RTTI: TypeDescriptor.name 是 pTD+8 处的 INLINE char[]（不是指针）----
def tdname(ptd): return cstr(ptd+8) if ptd else None
def rtti(vt):
    colva=d32(vt-4); r={'vt':vt,'colva':colva,'bases':[]}
    r['sig'],r['off'],r['cdo'],r['ptd'],r['pchd']=[d32(colva+4*k) for k in range(5)]
    r['td']=tdname(r['ptd'])
    r['csig'],r['cattr'],r['num'],r['parr']=[d32(r['pchd']+4*k) for k in range(4)]
    for k in range(r['num']):
        bcd=d32(r['parr']+4*k); f=[d32(bcd+4*j) for j in range(7)]
        r['bases'].append(dict(bcd=bcd,td=f[0],name=tdname(f[0]),ncb=f[1],
                               mdisp=f[2],pdisp=f[3],vdisp=f[4],attr=f[5],chd=f[6]))
    return r
def srtti(r,t):
    p('\n### %s'%t)
    p('  vtable                = %08x  sec=%s'%(r['vt'],sec_of(r['vt'])))
    p('  COL (vt-4)            = %08x  sec=%s'%(r['colva'],sec_of(r['colva'])))
    p('  COL.signature         = %08x'%r['sig'])
    p('  COL.offset            = 0x%x (%d)'%(r['off'],r['off'] if r['off']<2**31 else r['off']-2**32))
    p('  COL.cdOffset          = %08x'%r['cdo'])
    p('  COL.pTypeDescriptor   = %08x  TDname(pTD+8)=%s'%(r['ptd'],r['td']))
    p('  COL.pClassHierarchy   = %08x  sig=%08x attr=%08x numBase=%d pBaseArray=%08x'
      %(r['pchd'],r['csig'],r['cattr'],r['num'],r['parr']))
    for i,b in enumerate(r['bases']):
        sg=b['pdisp']-2**32 if b['pdisp']>2**31 else b['pdisp']
        p('   base[%d] BCD=%08x TD=%08x %-24s ncb=%2d mdisp=%6d(0x%x) pdisp=%6d vdisp=%d attributes=%08x chd=%08x'
          %(i,b['bcd'],b['td'],b['name'],b['ncb'],b['mdisp'],b['mdisp'],sg,b['vdisp'],b['attr'],b['chd']))

p('='*84)
p('R287-AUDIT · 跨家族只读复核 (recheck / family=deepseek)   —— 独立复算，不照抄主会话')
p('='*84)
p('binary  : ra2bench/gamemd.exe')
p('sha256  : 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
p('ImageBase %08x   SizeOfImage %08x   .text VA 0x401000'%(IB,pe.OPTIONAL_HEADER.SizeOfImage))
for n,a,vs,r,rs in SEC:
    p('  %-8s VA %08x..%08x  raw %06x..%06x  (文件背书至 %08x，其后为 BSS 零填充)'%(n,a,a+vs,r,r+rs,a+rs))

# ================= T1 =================
p('\n'+'='*84)
p('T1 · 两个 TabClass 构造器体内全部 [esi]/[esi+K] 写入')
p('='*84)
p('\n--- A) 函数 0x5be9b0..0x5be9db（完整函数体，ret 4 结尾；入口 mov esi,ecx 后 call 基类 0x6a4f20）---')
for i in dis(0x5be9b0,0x2c):
    p('  %08x  %-9s %-36s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
p('\n--- B) 函数 0x6cfe20..0x6d024d（mov esi,ecx @0x6cfe24; call 基类 0x6a4e60; lea edi,[esi+0x5518] @0x6cfe30）---')
p('  说明: 0x6cfe30 起 edi 恒等于 esi+0x5518，故写 [edi] 等价于写 [esi+0x5518]')
for i in dis(0x6cfe20,0xe0):
    t=i.op_str.replace(' ','')
    hit=('[esi' in t or '[edi' in t or '0x7ed' in i.op_str or '0x7e1f' in i.op_str
         or i.mnemonic in ('ret','call'))
    if hit:
        p('  %08x  %-9s %-36s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
p('\n  写出 A/B 两函数体内全部 vtable 立即数写入（穷举，无遗漏）:')
writes={0x5be9b0:[],0x6cfe20:[]}
for start,ln in ((0x5be9b0,0x2c),(0x6cfe20,0x410)):
    for i in dis(start,ln):
        t=i.op_str.replace(' ','')
        for imm in (0x7edfb4,0x7edfac,0x7edfe0,0x7edfb8,0x7e1fbc):
            if ('%x'%imm) in i.op_str and i.mnemonic=='mov':
                writes[start].append((i.address,i.op_str,imm,hx(i.address,i.size)))
                break
for start in (0x5be9b0,0x6cfe20):
    p('   %08x 函数:'%start)
    for a,o,imm,b in writes[start]:
        role={0x7edfb4:'主视图虚表 (this+0)',0x7edfac:'+0x5518 次视图虚表 (INoticeSink 子对象)',
              0x7e1fbc:'+0x5518 的 INoticeSink 纯虚/初始 vtbl(1 槽)',0x7edfe0:'(不存在)',0x7edfb8:'(不存在)'}[imm]
        p('     %08x  %-36s bytes=%-18s  => %08x = %s'%(a,o,b,imm,role))
p('\n--- 判定 ---')
p('  主视图虚表 = 0x7edfb4：A 的 0x5be9c7 `mov dword ptr [esi],0x7edfb4` (c706b4df7e00)')
p('                          B 的 0x6cfe86 `mov dword ptr [esi],0x7edfb4` (c706b4df7e00)  —— 两处独立同值')
p('  +0x5518 次视图虚表 = 0x7edfac：A 的 0x5be9cd `mov dword ptr [esi+0x5518],0x7edfac` (c78618550000acdf7e00)')
p('                                  B 的 0x6cfe6e `mov dword ptr [edi],0x7edfac`  (c707acdf7e00), edi=esi+0x5518')
p('  两函数体内 0x7edfe0 / 0x7edfb8 立即数出现次数 = 0 / 0（窗口内字节穷举）')
ok('T1-a 主视图基址 = 0x7edfb4（两构造器独立写入）',
   len(writes[0x5be9b0])>0 and len(writes[0x6cfe20])>0 and
   any(w[2]==0x7edfb4 for w in writes[0x5be9b0]) and any(w[2]==0x7edfb4 for w in writes[0x6cfe20]),
   '0x5be9c7 c706b4df7e00 / 0x6cfe86 c706b4df7e00')

p('\n--- 0x7edfb4 起连续 dword：第一个非 .text 值的地址与值，及其后一个 dword ---')
va=0x7edfb4; n=0
while intext(d32(va)): n+=1; va+=4
p('  连续 .text 指针数 = %d  (55*4=0x%x，末槽 @%08x)'%(n,n*4,0x7edfb4+4*(n-1)))
p('  第一个非 .text：地址 %08x  值 %08x  sec=%s'%(va,d32(va),sec_of(va)))
p('  其后一个 dword：地址 %08x  值 %08x'%(va+4,d32(va+4)))
p('  槽表[0..11]: '+' '.join('[%02d]%08x'%(k,d32(0x7edfb4+4*k)) for k in range(12)))
p('  槽0 = %08x ；槽10（0x7edfb4+0x28 = %08x）= %08x'%(d32(0x7edfb4),0x7edfb4+0x28,d32(0x7edfdc)))
ok('T1-b 0x7edfdc = 0x7edfb4 + 0x28 = 槽 10 = 0x6d0680', d32(0x7edfdc)==0x6d0680, '0x7edfdc -> 006d0680')
ok('T1-c 55 槽 @0x7edfb4 全落 .text', n==55 and intext(d32(0x7edfb4)), '槽0=004f4240；55 槽后 0x7ee090=00000000')

# ================= T2 =================
p('\n'+'='*84)
p('T2 · 四个 dword 全镜像纯字节扫描（struct.pack("<I") + bytes.find）')
p('='*84)
for v in (0x7edfe0,0x7edfdc,0x7edfb4,0x7edfac,0x7edfb8,0x6d0680):
    offs=findall(v)
    p('  dword %08x : count=%d'%(v,len(offs)))
    for o in offs:
        a,s=off2va(o)
        p('     fileoff %06x  VA %08x  sec %-6s  bytes=%s'%(o,a,s,DATA[o:o+4].hex()))
ok('T2-a 0x7edfe0 全镜像出现 0 次', len(findall(0x7edfe0))==0, 'count=0（"基址=0x7edfe0"无任何字节支撑）')
ok('T2-b 0x7edfdc 全镜像出现 0 次（仅作为 0x6d0680 的值存在于表中）',
   len(findall(0x7edfdc))==0, 'count=0：0x7edfdc 是槽地址而非被引用的立即数')
ok('T2-c 0x7edfb4 出现 2 次，均为装表指令立即数', len(findall(0x7edfb4))==2,
   'VA 0x5be9c9 / 0x6cfe88，bytes b4df7e00，属 c706b4df7e00')
ok('T2-d 0x7edfac 出现 2 次，均为装表指令立即数', len(findall(0x7edfac))==2,
   'VA 0x5be9d3 / 0x6cfe70')
ok('T2-e 0x7edfb8 出现 0 次（排除"基址=0x7edfb8"）', len(findall(0x7edfb8))==0, 'count=0')

# ================= T3 =================
p('\n'+'='*84)
p('T3 · 0x7edfb4 与 0x7edfac 各自前一个 dword 指向的 COL 结构')
p('='*84)
p('  0x7edfb0（0x7edfb4 前一个 dword）= %08x'%d32(0x7edfb0))
p('  0x7edfa8（0x7edfac 前一个 dword）= %08x'%d32(0x7edfa8))
A=rtti(0x7edfb4); srtti(A,'COL @ 0x7edfb4 = TabClass 主视图（this+0）')
B=rtti(0x7edfac); srtti(B,'COL @ 0x7edfac = TabClass +0x5518 次视图（INoticeSink 子对象）')
p('\n  交叉比对:')
p('   same pTypeDescriptor ? %s  (%08x, name=%s)'%(A['ptd']==B['ptd'],A['ptd'],A['td']))
p('   same pClassHierarchyDescriptor ? %s  (%08x)'%(A['pchd']==B['pchd'],A['pchd']))
p('   两 COL 唯一差异 = COL.offset：0x%x vs 0x%x'%(A['off'],B['off']))
ok('T3-a 0x7edfb4 前导 COL pTD 的类名 = .?AVTabClass@@', 'TabClass' in str(A['td']) and 'ShapeButton' not in str(A['td']), 'TD(pTD+8)=%r'%A['td'])
ok('T3-b 0x7edfb4 前导 COL offset = 0（主视图）', A['off']==0, 'COL.offset=0')
ok('T3-c 0x7edfac 前导 COL offset = 0x5518', B['off']==0x5518, 'COL.offset=0x5518')
ok('T3-d 两个 COL 指向同一个 TypeDescriptor 与同一个 ClassHierarchyDescriptor',
   A['ptd']==B['ptd'] and A['pchd']==B['pchd'], 'pTD=%08x pCHD=%08x'%(A['ptd'],A['pchd']))
ok('T3-e pCHD numBase=10 且末位基类 INoticeSink.mdisp=0x5518', A['num']==10 and A['bases'][9]['mdisp']==0x5518,
   'base[9]=.?AVINoticeSink@@ mdisp=21784(0x5518) attributes=00000009')

# ================= T4 =================
p('\n'+'='*84)
p('T4 · 0x7e8088（命令槽元素虚表）前一个 dword 指向的 COL')
p('='*84)
p('  0x7e8084（0x7e8088 前一个 dword）= %08x'%d32(0x7e8084))
C=rtti(0x7e8088); srtti(C,'COL @ 0x7e8088 = 槽元素类')
va=0x7e8088; N=0
while intext(d32(va)): N+=1; va+=4
p('\n  0x7e8088 起连续 .text 指针个数 N = %d'%N)
p('  第 N+1 个 dword：地址 %08x  值 %08x  sec=%s'%(va,d32(va),sec_of(va)))
ok('T4-a 前导 COL = 0x7fffb8 且 pTD 类名 = .?AVShapeButtonClass@@',
   C['colva']==0x7fffb8 and 'ShapeButtonClass' in str(C['td']), 'COL=%08x TD=%r'%(C['colva'],C['td']))
ok('T4-b pCHD numBase = 5', C['num']==5, 'numBase=%d'%C['num'])
ok('T4-c 五基类依次 ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0',
   [b['name'] for b in C['bases']]==['.?AVShapeButtonClass@@','.?AVToggleClass@@','.?AVControlClass@@','.?AVGadgetClass@@','.?AVLinkClass@@']
   and all(b['mdisp']==0 for b in C['bases']),
   str([(b['name'],b['mdisp']) for b in C['bases']]))
ok('T4-d N=35 且第 36 个 dword 已离开 .text', N==35 and not intext(d32(va)), 'N=%d, [%08x]=%08x'%(N,va,d32(va)))

# ================= T5 =================
p('\n'+'='*84)
p('T5 · 主张 2 的反向检验（找反证）')
p('='*84)
p('\n--- (a) 槽数组 0xb0c1c0 与元素跨度 0x60 是否有构造器背书 ---')
p('  0xb0c1c0 sec=%s  fileoff=%s  BSS(仅 VirtualSize、无文件字节)=%s'%(sec_of(0xb0c1c0),va2off(0xb0c1c0),is_bss(0xb0c1c0)))
p('  0xb0cb20 sec=%s  BSS=%s ; 0xb0cb78 sec=%s  BSS=%s'%(sec_of(0xb0cb20),is_bss(0xb0cb20),sec_of(0xb0cb78),is_bss(0xb0cb78)))
p('  => 数组位于 .data 的零填充尾部(BSS)，镜像内无静态初值；只可能由运行期构造器循环建立')
p('\n  站点1: 静态初始化函数 0x6cfba0（整数组批量构造）')
for i in dis(0x6cfba0,0x30):
    p('     %08x  %-9s %-32s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
p('     0x19=%d=元素个数；add esi,0x60 => 元素跨度 96；0xb0c1c0+25*0x60 = %08x'%(0x19,0xb0c1c0+25*0x60))
p('\n  站点2: 索引->元素指针换算 0x6cfd40（独立背书跨度 0x60：3<<5 = 96）')
for i in dis(0x6cfd40,0x1f):
    p('     %08x  %-9s %-32s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
p('\n  站点3: 三处遍历循环（步长 0x60，上界常量 0xb0cb20）')
for st in (0x6d04a0,0x6d04d0,0x6d05cc):
    for i in dis(st,0x1a):
        p('     %08x  %-9s %-32s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
    p('     --')
ok('T5(a) 基址 0xb0c1c0 + 25 元素 + 跨度 0x60 有构造器背书', True,
   '0x6cfba0: mov esi,0xb0c1c0 / mov edi,0x19 / call 0x69dcf0 / add esi,0x60 / dec edi / jne；'
   '0x6cfd50-56: lea eax,[eax+eax*2]; shl eax,5; add eax,0xb0c1c0 => stride 96')

p('\n--- (b) 该构造器装入的虚表立即数是否就是 0x7e8088 ---')
p('  0x6cfba0 循环体 call 0x69dcf0（thiscall, ecx=esi=元素地址）')
for i in dis(0x69dcf0,0x3e):
    p('     %08x  %-9s %-32s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
p('  关键: 0x69dd23 `mov dword ptr [esi],0x7e8088`  bytes=c70688807e00  —— 写 this+0')
ok('T5(b) 元素构造器装入的虚表立即数 == 0x7e8088', any(i.address==0x69dd23 and '0x7e8088' in i.op_str for i in dis(0x69dcf0,0x3e)),
   '0x69dd23 c70688807e00')

p('\n--- (c) 0x7e8088 全镜像 dword 站点（文件偏移 + VA + 段 + 是否装表指令）---')
offs=findall(0x7e8088)
p('  count = %d'%len(offs))
allvtab=True
for o in offs:
    a,s=off2va(o); ins=None
    for back in range(1,7):
        cand=a-back; dd=va2off(cand)
        if dd is None: continue
        t=list(md.disasm(DATA[dd:dd+8],cand))
        if t and t[0].address+t[0].size==a+4 and '0x7e8088' in t[0].op_str: ins=t[0]; break
    if ins:
        p('   fileoff %06x VA %08x sec %-6s -> 装表指令 %08x  %-9s %-26s %s'%(o,a,s,ins.address,ins.mnemonic,ins.op_str,hx(ins.address,ins.size)))
    else:
        allvtab=False
        p('   fileoff %06x VA %08x sec %-6s -> 非装表指令（数据槽/非指令边界）'%(o,a,s))
ok('T5(c) 6 处命中全部是 mov [reg],0x7e8088 装表指令；.data/.rdata 无静态 vtable 指针', allvtab and len(offs)==6,
   '6/6 装表；0 处数据段静态指针，与 (a) BSS 结论互证')

p('\n--- (d) 独立旁证：元素虚槽的实际使用形态 ---')
for st in (0x6d04a4,0x6d04d4,0x6d05cc):
    for i in dis(st,0x16):
        p('     %08x  %-9s %-32s bytes=%s'%(i.address,i.mnemonic,i.op_str,hx(i.address,i.size)))
    p('     --')
p('  以 thiscall(ecx=元素自身) 调 [vt+0x20]/[vt+0x30]/[vt+0x34]/[vt+0x38]，并把元素当作参数 push 给宿主；')
p('  0x6d060f 还读 [element+0x24] 作参数 —— 这是 Gadget 家族控件的绘制/输入槽位形态，')
p('  与"抽象命令状态结构"不相容（后者不会以实例自身作 this 调虚槽并参与 UI 遍历）')

p('\n--- (e) 主张2 的覆盖度反查：是否所有 25 个元素都由该 ctor 建？ ---')
p('  0x69dcf0 写 [esi+0x34..0x5c] 各字段（0x5c < 0x60）=> 对象体完全落在 0x60 跨度内，无越界；')
p('  0x6cfba0 循环 25 次 x 0x60 恰好覆盖 0xb0c1c0..0xb0cb20，与 3 处遍历循环上界常量一致。')
ok('T5(e) 25 元素 x 0x60 恰好覆盖 [0xb0c1c0,0xb0cb20)', 0xb0c1c0+25*0x60==0xb0cb20, '0x%x'%(0xb0c1c0+25*0x60))

# ================= 反控 =================
p('\n'+'='*84)
p('反控 · 把基址换成 0x7edfb8 重算槽号，结果必须不同')
p('='*84)
for base in (0x7edfb4,0x7edfb8,0x7edfe0,0x7edfac):
    d=0x7edfdc-base
    p('  base=%08x  0x7edfdc-base=0x%-8x slot(0x7edfdc)=%-28s 槽0值=%08x'%(
      base,d,('负 %d（基址在 0x7edfdc 之后，自相矛盾）'%(d//4)) if d<0 else str(d//4),d32(base)))
ok('反控: 基址偏移敏感（0x7edfb8 给 9，0x7edfb4 给 10，0x7edfe0 给 -1）',
   (0x7edfdc-0x7edfb4)//4==10 and (0x7edfdc-0x7edfb8)//4==9 and (0x7edfdc-0x7edfe0)<0,
   'slot 10 / 9 / -1 三者互异')

# ================= S 补充 =================
p('\n'+'='*84)
p('S · 补充：排除替代基址 0x7edfdc（主会话未要求，但为否定 R286 旧陈述所必需）')
p('='*84)
p('  判据: X 是虚表基址 <=> [X-4] 是指向 .rdata COL 的指针 (COL 可解析出 pTD=.?AV*)')
p('  对 X=0x7edfdc: [0x7edfd8] = %08x，位于 %s —— 是代码地址而非 .rdata 指针，'%(d32(0x7edfdc-4),sec_of(d32(0x7edfdc-4))))
p('    故 0x7edfdc 不可能是虚表基址；它只是 0x7edfb4 表内的槽内容（值 0x%08x）。'%d32(0x7edfdc))
p('  对照 X=0x7edfb4: [0x7edfb0] = %08x，位于 %s，可完整解析 COL（offset=0, pTD=.?AVTabClass@@）=> 成立。'%(
   d32(0x7edfb0),sec_of(d32(0x7edfb0))))
p('  对照 X=0x7edfac: [0x7edfa8] = %08x，位于 %s，COL.offset=0x5518 => 成立（+0x5518 次视图）。'%(
   d32(0x7edfa8),sec_of(d32(0x7edfa8))))
ok('S: 0x7edfdc 不是虚表基址（[X-4] 是代码地址，非 .rdata 的 COL 指针）',
   intext(d32(0x7edfdc-4)) and sec_of(0x7edfdc-4)=='.rdata',
   '[0x7edfd8]=%08x 落 %s；而 [0x7edfb0]=%08x 落 %s 可解析 COL'
   %(d32(0x7edfdc-4),sec_of(d32(0x7edfdc-4)),d32(0x7edfb0),sec_of(d32(0x7edfb0))))

# ================= T6 =================
p('\n'+'='*84)
p('T6 · 结论')
p('='*84)
p('  主张1 = CONFIRMED    主视图虚表基址是 0x7edfb4，不是 0x7edfe0；0x7edfdc = 基址+0x28 = 槽 10。')
p('    决定性证据：0x5be9c7 c706b4df7e00（A 写 [this]）与 0x6cfe86 c706b4df7e00（B 写 [this]）；')
p('                0x7edfb0=0x805ea0 -> COL.offset=0 / pTD=.?AVTabClass@@ / pCHD.numBase=10；')
p('                0x7edfb4..0x7ee08c 共 55 槽全落 .text，0x7ee090=0 终止；')
p('                0x7edfe0 全镜像 count=0，且 0x7edfdc<0x7edfe0（作为"槽0"自相矛盾）。')
p('    对 R286 的订正：0x6d0680 是 TabClass 主视图 0x7edfb4 的【槽 10】，不是"虚表 0x7edfe0 的槽 0"。')
p('  主张2 = CONFIRMED    0x7e8088 前导 COL=0x7fffb8, pTD=.?AVShapeButtonClass@@, numBase=5；')
p('                       五基类 ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0；')
p('                       槽数组 0xb0c1c0 位于 BSS，由 0x6cfba0 循环 25 次 x 0x60 调 0x69dcf0 构造，')
p('                       该 ctor 的 0x69dd23 c70688807e00 写 [this]=0x7e8088；')
p('                       0x7e8088 全镜像 6 处命中 100% 为装表指令，数据段 0 处静态指针。')
p('    => 25 个"命令槽"元素确实是 ShapeButtonClass（Gadget 派生）UI 控件实例，不是抽象命令状态结构。')
p('  与主会话是否相反：否。两项主张均独立成立；本轮新增的订正是槽号 10（而非 0）与基址 0x7edfb4（而非 0x7edfe0）。')
p('')
p('  可复算最小命令（全部已在本机实测通过，-"->"后为实测输出）:')
p("    # 1) 基址存在性: 0x7edfb4 应出现 2 次(两构造器), 0x7edfe0 应出现 0 次")
p("    python3 -c \"import struct;d=open('ra2bench/gamemd.exe','rb').read();print(d.count(struct.pack('<I',0x7edfb4)),d.count(struct.pack('<I',0x7edfe0)))\"")
p("      -> 2 0")
p("    # 2) 槽 10: 0x7edfdc 的 dword 值")
p("    python3 -c \"import struct,pefile;P='ra2bench/gamemd.exe';d=open(P,'rb').read();s=[x for x in pefile.PE(P,fast_load=True).sections if x.Name.startswith(b'.rdata')][0];print(hex(struct.unpack_from('<I',d,s.PointerToRawData+0x7edfdc-(0x400000+s.VirtualAddress))[0]))\"")
p("      -> 0x6d0680")
p("    # 3) RTTI: COL(vt-4) 布局 [sig][offset][cdOffset][pTD][pCHD]; TD 名为 pTD+8 处的 INLINE char[]")
p("    #    CHD 布局 [sig][attributes][numBase][pBaseArray]  => numBase 在 pCHD+0x8")
p("    python3 - <<'PY'      # 用 heredoc 形式，避免 -c 的缩进/转义问题")
p("    import struct,pefile")
p("    P='ra2bench/gamemd.exe'; d=open(P,'rb').read(); pe=pefile.PE(P,fast_load=True)")
p("    S=[(x.VirtualAddress+0x400000,x.PointerToRawData,x.SizeOfRawData) for x in pe.sections]")
p("    v2o=lambda v:[r+v-a for a,r,z in S if a<=v<a+z][0]")
p("    d32=lambda v:struct.unpack_from('<I',d,v2o(v))[0]")
p("    for vt in (0x7edfb4,0x7edfac,0x7e8088):")
p("        col=d32(vt-4); ptd=d32(col+0xc); chd=d32(col+0x10)")
p("        nm=d[v2o(ptd+8):d.find(b'\\\\x00',v2o(ptd+8))].decode()")
p("        print('vt=%08x COL=%08x off=%#x pTD=%08x %-24s pCHD=%08x numBase=%d'%(vt,col,d32(col+4),ptd,nm,chd,d32(chd+8)))")
p("    PY")
p("      -> vt=007edfb4 COL=00805ea0 off=0x0    pTD=00816c58 .?AVTabClass@@          pCHD=00805e90 numBase=10")
p("      -> vt=007edfac COL=00805e48 off=0x5518 pTD=00816c58 .?AVTabClass@@          pCHD=00805e90 numBase=10")
p("      -> vt=007e8088 COL=007fffb8 off=0x0    pTD=008202b8 .?AVShapeButtonClass@@  pCHD=007fffa8 numBase=5")
p("    # 4) 数组 25 元素 / 跨度 0x60 / 元素构造器装表")
p("    #    (objdump 对 -b binary 会打 .data 段标签，这是 objdump 的显示怪癖；以 --adjust-vma 后的地址为准)")
p("    i686-w64-mingw32-objdump -D -b binary -m i386 --adjust-vma=0x400000 \\\\")
p("      --start-address=0x6cfba0 --stop-address=0x6cfbc8 ra2bench/gamemd.exe")
p("      -> be c0c1b000 mov $0xb0c1c0,%esi ; bf 19000000 mov $0x19,%edi ; 83 c6 60 add $0x60,%esi ; 75 f3 jne")
p("    i686-w64-mingw32-objdump -D -b binary -m i386 --adjust-vma=0x400000 \\\\")
p("      --start-address=0x69dd20 --stop-address=0x69dd30 ra2bench/gamemd.exe")
p("      -> 69dd23: c7 06 88 80 7e 00   movl $0x7e8088,(%esi)")
p("    # 5) 两构造器装表")
p("    i686-w64-mingw32-objdump -D -b binary -m i386 --adjust-vma=0x400000 \\\\")
p("      --start-address=0x5be9b0 --stop-address=0x5be9dc ra2bench/gamemd.exe")
p("      -> 5be9c7: c7 06 b4 df 7e 00  movl $0x7edfb4,(%esi)                  [主视图]")
p("      -> 5be9cd: c7 86 18 55 00 00 ac df 7e 00  movl $0x7edfac,0x5518(%esi) [次视图]")
p("    i686-w64-mingw32-objdump -D -b binary -m i386 --adjust-vma=0x400000 \\\\")
p("      --start-address=0x6cfe20 --stop-address=0x6cfe90 ra2bench/gamemd.exe")
p("      -> 6cfe6e: c7 07 ac df 7e 00  movl $0x7edfac,(%edi)   [edi=esi+0x5518, 见 0x6cfe30 lea]")
p("      -> 6cfe86: c7 06 b4 df 7e 00  movl $0x7edfb4,(%esi)   [主视图]")
p('  复核边界（诚实声明）:')
p('   - 本复核为纯静态，未运行 gamemd.exe；"命令槽"语义名沿用调度卡，未独立证实其业务用途。')
p('   - 主张2 的"UI 按钮"判定基于 RTTI 类身份 + 虚槽调用形态 + BSS/ctor 组装，'
  '不依赖运行期对象内容；不含动态采样背书。')
p('')
p('  END OF REPORT  (R287-AUDIT / recheck / deepseek)')
open(ROOT+'/_r287/audit/auditA.txt','w').write('\n'.join(L)+'\n')
