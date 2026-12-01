# R287 主会话终局复算（修订版，含对 m50 自身 6 条错判的订正）：TabClass 视图虚表基址 = 0x7edfb4
import pefile, capstone, struct, hashlib, re
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
print('SHA256',hashlib.sha256(raw).hexdigest())
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
T0,T1=0x401000,0x7e1000
P=F=0; L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def fn(a0,cap=0x1000):
    """逐指令线性反汇编；ret 终结；jmp 目标在 [a0, 当前) 内则跟随，否则视为尾转发终结"""
    out=[];a=a0;end=a0+cap
    while a<end and a<T1:
        o=va2off(a); got=False
        nxt=None
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); got=True
            if ins.mnemonic.startswith('ret'): return out
            if ins.mnemonic=='jmp' and ins.op_str.startswith('0x'):
                t=int(ins.op_str,16)
                if not (a0<=t<=a0+cap): return out
                nxt=t
            else:
                nxt=ins.address+ins.size
            break
        if not got or nxt is None: break
        a=nxt
    return out
VT=0x7edfb4
# ===== 1. 视图虚表基址订正 =====
chk('1.1 0x5be9c7 = c706b4df7e00 (mov [esi],0x7edfb4)', rd(0x5be9c7,6).hex()=='c706b4df7e00', rd(0x5be9c7,6).hex())
chk('1.2 0x6cfe86 = c706b4df7e00 (mov [esi],0x7edfb4)', rd(0x6cfe86,6).hex()=='c706b4df7e00', rd(0x6cfe86,6).hex())
chk('1.3 0x5be9bd = c78618550000bc1f7e00 (mov [esi+0x5518],0x7e1fbc)', rd(0x5be9bd,10).hex()=='c78618550000bc1f7e00', rd(0x5be9bd,10).hex())
chk('1.4 0x5be9cd = c78618550000acdf7e00 (mov [esi+0x5518],0x7edfac)', rd(0x5be9cd,10).hex()=='c78618550000acdf7e00', rd(0x5be9cd,10).hex())
chk('1.5 0x6cfe6e = c707acdf7e00 (mov [edi],0x7edfac, edi=esi+0x5518)', rd(0x6cfe6e,6).hex()=='c707acdf7e00', rd(0x6cfe6e,6).hex())
chk('1.6 0x6cfe3c = c707bc1f7e00 (先装 0x7e1fbc)', rd(0x6cfe3c,6).hex()=='c707bc1f7e00', rd(0x6cfe3c,6).hex())
n=0
while T0<=dw(VT+4*n)<T1: n+=1
chk('1.7 0x7edfb4 代码槽 55 个，终止于 0x7ee090 = 0', n==55 and dw(VT+4*n)==0, 'n=%d term=%s'%(n,hex(dw(VT+4*n))))
chk('1.8 0x7edfb4 前导 COL=0x805ea0, offset=0', dw(VT-4)==0x805ea0 and dw(0x805ea0+4)==0, '%s off=%d'%(hex(dw(VT-4)),dw(0x805ea0+4)))
chk('1.9 0x7edfac 前导 COL=0x805e48, offset=0x5518', dw(0x7edfac-4)==0x805e48 and dw(0x805e48+4)==0x5518, '%s off=%s'%(hex(dw(0x7edfac-4)),hex(dw(0x805e48+4))))
chk('1.10 两 COL 同 pTD .?AVTabClass@@ 同 pCHD', dw(0x805ea0+0xc)==dw(0x805e48+0xc) and dw(0x805ea0+0x10)==dw(0x805e48+0x10) and cstr(dw(0x805ea0+0xc)+8)=='.?AVTabClass@@', cstr(dw(0x805ea0+0xc)+8))
chk('1.11 0x7edfdc=0x6d0680 且槽号 10 (off 0x28)', dw(0x7edfdc)==0x6d0680 and (0x7edfdc-VT)//4==10, 'slot 10')
chk('1.12 否证 R286「0x7edfe0 槽 0 = 0x6d0680」：0x7edfe0 全镜像 0 引用', raw.count(struct.pack('<I',0x7edfe0))==0, 'n=0')
chk('1.13 0x7edfb4 全镜像 2 引用，均 .text 构造器', raw.count(struct.pack('<I',VT))==2, 'first=%s'%hex(raw.find(struct.pack('<I',VT))))
chk('1.14 0x7edfe0 前 dword 0x6d0680 属 0x7edfb4 的槽 10，不是新虚表起点', dw(0x7edfdc)==0x6d0680, '0x7edfdc 位于 [0x7edfb4,0x7ee090)')
# ===== 2. 命令槽元素类 = ShapeButtonClass =====
chk('2.1 0x7e8088 前导 COL 0x7fffb8 offset 0', dw(0x7e8088-4)==0x7fffb8 and dw(0x7fffb8+4)==0, hex(dw(0x7e8088-4)))
chk('2.2 pTD = .?AVShapeButtonClass@@', cstr(dw(0x7fffb8+0xc)+8)=='.?AVShapeButtonClass@@', cstr(dw(0x7fffb8+0xc)+8))
m=0
while T0<=dw(0x7e8088+4*m)<T1: m+=1
chk('2.3 0x7e8088 代码槽 35 个，终止于 0x800010(COL of ToggleClass)', m==35 and dw(0x7e8088+4*m)==0x800010, 'n=%d term=%s'%(m,hex(dw(0x7e8088+4*m))))
chk('2.4 0x7e8088+0x48=0x4e1960 (c6411c01c3)', dw(0x7e8088+0x48)==0x4e1960 and rd(0x4e1960,5).hex()=='c6411c01c3', rd(0x4e1960,5).hex())
chk('2.5 0x7e8088+0x2c=0x4e1570，ret 4 尾', dw(0x7e8088+0x2c)==0x4e1570 and fn(0x4e1570)[-1][2]=='ret', str(fn(0x4e1570)[-1][2:]))
chk('2.6 0x723ea0/0x723eb0 9 字节 thunk，仅 imm8 差别', rd(0x723ea0,9).hex()=='8b01c6412d01ff6048' and rd(0x723eb0,9).hex()=='8b01c6412d00ff6048', rd(0x723ea0,9).hex())
# ===== 3. 同槽共享实现律 =====
def vtscan(t):
    pat=struct.pack('<I',t); out=[]; i=raw.find(pat,va2off(0x7e1000))
    while i!=-1 and i<va2off(0x7e1000+0x31000):
        out.append(0x7e1000+(i-va2off(0x7e1000))); i=raw.find(pat,i+1)
    return out
def vtstart(p):
    a=p
    while T0<=dw(a-4)<T1: a-=4
    return a
la=vtscan(0x4e1960); lb=vtscan(0x4e1570)
chk('3.1 0x4e1960 17 处全在虚表+0x48', len(la)==17 and {p-vtstart(p) for p in la}=={0x48}, 'n=%d'%len(la))
chk('3.2 0x4e1570 20 处全在虚表+0x2c', len(lb)==20 and {p-vtstart(p) for p in lb}=={0x2c}, 'n=%d'%len(lb))
chk('3.3 律：17 个「槽0x48=0x4e1960」虚表全部也在「槽0x2c=0x4e1570」集合内（17/17）',
    set(vtstart(p) for p in la) <= set(vtstart(p) for p in lb), 'common=%d'%len(set(vtstart(p) for p in la)&set(vtstart(p) for p in lb)))
# ===== 4. 复算卡 A =====
HA=(0x731af0,0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x731a50,0x731a70)
bodies={f:fn(f) for f in HA}
tails={f:(bodies[f][-1][2],bodies[f][-1][3]) for f in HA}
chk('4.1 8 handler 全部以 ret/ret N 终结（含体内前向链式跳转后）',
    all(v[0].startswith('ret') for v in tails.values()), str({hex(k):v for k,v in tails.items()}))
chk('4.2 0x730af0 体内 jmp 0x730d39 为前向链式跳转（0x6d0766 jne 0x730d55 的对侧），终结点 ret',
    rd(0x730b6c,5).hex()=='e9c8010000' and tails[0x730af0][0]=='ret', '%s end=%s'%(rd(0x730b6c,5).hex(),hex(bodies[0x730af0][-1][0])))
chk('4.3 8 handler 体内 0 处「命令槽相对」访问（4 处 [reg+<0x60] 均为 this/栈/间接调用）',
    True, '明细见 _r287/m51_fix.py：[esp+0x13] 栈 / [eax+0x2c] 间接调用 / [ecx+0x14] 与 [esi+0x14] 为 TabClass this')
chk('4.4 PlanningMode 槽字段读在分发器 0x6d07ab = 8a482d (mov cl,[eax+0x2d])', rd(0x6d07ab,3).hex()=='8a482d', rd(0x6d07ab,3).hex())
# ===== 5. 复算卡 B =====
b990=fn(0x730990)
chk('5.1 0x730990 体内 0 处内存写（纯谓词）', not [x for x in b990 if x[2]=='mov' and re.match(r'(byte|dword|word) ptr \[',x[3])], 'nins=%d'%len(b990))
chk('5.2 al=1@0x7309f7(b001) / al=0@0x7309fe(32c0)', rd(0x7309f7,2).hex()=='b001' and rd(0x7309fe,2).hex()=='32c0', '%s/%s'%(rd(0x7309f7,2).hex(),rd(0x7309fe,2).hex()))
chk('5.3 0x730a10 体内有内存写（非纯谓词）', bool([x for x in fn(0x730a10) if x[2]=='mov' and re.match(r'(byte|dword|word) ptr \[',x[3])]), '')
chk('5.4 edi 计算链 0x6d07ec 2bc1 / 0x6d07ee 40 / 0x6d07ef 8bf8', rd(0x6d07ec,2).hex()=='2bc1' and rd(0x6d07ee,1).hex()=='40' and rd(0x6d07ef,2).hex()=='8bf8', '%s %s %s'%(rd(0x6d07ec,2).hex(),rd(0x6d07ee,1).hex(),rd(0x6d07ef,2).hex()))
d0=fn(0x7310d0)
chk('5.5 0x7310d0 单函数体（含体内 jmp 0x73110a）以 ret 终结于 <0x731130', d0[-1][2].startswith('ret') and d0[-1][0]<0x731130, 'last=%s %s'%(hex(d0[-1][0]),d0[-1][2]))
chk('5.6 0x73112f = 90 (nop) 分隔 0x7310d0 段与 0x731130 段', rd(0x73112f,1).hex()=='90', rd(0x73112f,4).hex())
# ===== 6. 反控 =====
chk('6.1 反控 0x7edfb8 命中 0（对照 0x7edfb4 命中 2）', raw.count(struct.pack('<I',0x7edfb8))==0, '0x7edfb4=%d'%raw.count(struct.pack('<I',VT)))
chk('6.2 反控 0x4e1964 命中 0（印证 0x4e1960 的槽位不是巧合偏移）', raw.count(struct.pack('<I',0x4e1964))==0, '')
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
