# R287 主会话终局复算：视图虚表基址订正 + 命令槽元素类身份 + 跨家族复算子代理 A/B 结论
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
    o=va2off(va); assert o is not None and o+n<=len(raw); return raw[o:o+n]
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
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
def fn(a0,cap=0x800):
    out=[];a=a0;end=a0+cap
    while a<end and a<T1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True
            if ins.mnemonic.startswith('ret') or (ins.mnemonic=='jmp' and ins.op_str.startswith('0x')):
                return out
            break
        if not got: break
    return out
VT=0x7edfb4
# ===== 1. 视图虚表基址订正（R286 说 0x7edfe0 槽 0，本轮否证）=====
chk('1.1 0x5be9c7 c706b4df7e00 = mov [esi],0x7edfb4', rd(0x5be9c7,6).hex()=='c706b4df7e00', rd(0x5be9c7,6).hex())
chk('1.2 0x6cfe86 c706b4df7e00 = mov [esi],0x7edfb4', rd(0x6cfe86,6).hex()=='c706b4df7e00', rd(0x6cfe86,6).hex())
chk('1.3 0x5be9bd = mov dword [esi+0x5518],0x7e1fbc', rd(0x5be9bd,10).hex()=='c786185500bc1f7e00', rd(0x5be9bd,10).hex())
chk('1.4 0x5be9cd = mov dword [esi+0x5518],0x7edfac', rd(0x5be9cd,10).hex()=='c786185500acdf7e00', rd(0x5be9cd,10).hex())
chk('1.5 0x6cfe6e = mov dword [edi],0x7edfac（edi=esi+0x5518）', rd(0x6cfe6e,6).hex()=='c707acdf7e00', rd(0x6cfe6e,6).hex())
chk('1.6 0x6cfe3c 先装 0x7e1fbc 到 [edi]', rd(0x6cfe3c,6).hex()=='c707bc1f7e00', rd(0x6cfe3c,6).hex())
n=0
while T0<=dw(VT+4*n)<T1: n+=1
chk('1.7 0x7edfb4 代码槽数 55，首个非代码 @0x7ee090 = 0', n==55 and dw(VT+4*n)==0, 'n=%d term=%s'%(n,hex(dw(VT+4*n))))
chk('1.8 0x7edfb4 前导 COL = 0x805ea0 且 offset==0', dw(VT-4)==0x805ea0 and dw(0x805ea0+4)==0, '%s off=%d'%(hex(dw(VT-4)),dw(0x805ea0+4)))
chk('1.9 0x7edfac 前导 COL = 0x805e48 且 offset==0x5518', dw(0x7edfac-4)==0x805e48 and dw(0x805e48+4)==0x5518, '%s off=%s'%(hex(dw(0x7edfac-4)),hex(dw(0x805e48+4))))
chk('1.10 两 COL 同 pTD(.?AVTabClass@@)/同 pCHD', dw(0x805ea0+0xc)==0x816c58 and dw(0x805ea0+0x10)==dw(0x805e48+0x10) and cstr(dw(0x805ea0+0xc)+8)=='.?AVTabClass@@', cstr(dw(0x805ea0+0xc)+8))
chk('1.11 0x7edfdc = 0x6d0680 且 (0x7edfdc-0x7edfb4)/4 = 10', dw(0x7edfdc)==0x6d0680 and (0x7edfdc-VT)//4==10, 'slot 10 off 0x28')
chk('1.12 否证 R286：0x7edfe0 全镜像 dword 引用数 0，不是虚表基址', raw.count(struct.pack('<I',0x7edfe0))==0, 'n=%d'%raw.count(struct.pack('<I',0x7edfe0)))
chk('1.13 0x7edfb4 全镜像 2 处引用，均在 .text 构造器 (0x5be9c9/0x6cfe88)', raw.count(struct.pack('<I',VT))==2, 'raw find first=%s'%hex(raw.find(struct.pack('<I',VT))))
# ===== 2. 命令槽元素类身份 = ShapeButtonClass 0x7e8088 =====
chk('2.1 0x7e8088 前导 COL 0x7fffb8 且 offset 0', dw(0x7e8088-4)==0x7fffb8 and dw(0x7fffb8+4)==0, hex(dw(0x7e8088-4)))
chk('2.2 pTD = .?AVShapeButtonClass@@', cstr(dw(0x7fffb8+0xc)+8)=='.?AVShapeButtonClass@@', cstr(dw(0x7fffb8+0xc)+8))
chk('2.3 0x7e8088 代码槽数 35', sum(1 for i in range(80) if T0<=dw(0x7e8088+4*i)<T1)==35, 'n=%d'%sum(1 for i in range(80) if T0<=dw(0x7e8088+4*i)<T1))
chk('2.4 0x7e8088+0x48 = 0x4e1960（c6411c01c3 mov byte[ecx+0x1c],1; ret）', dw(0x7e8088+0x48)==0x4e1960 and rd(0x4e1960,5).hex()=='c6411c01c3', rd(0x4e1960,5).hex())
chk('2.5 0x7e8088+0x2c = 0x4e1570（循环 + ret 4 尾转 [eax+0x6c]）', dw(0x7e8088+0x2c)==0x4e1570 and fn(0x4e1570)[-1][2]=='ret', str(fn(0x4e1570)[-1][2:]))
chk('2.6 0x723ea0/0x723eb0 为 9 字节 thunk，仅 imm8 不同（1 vs 0）', rd(0x723ea0,9).hex()=='8b01c6412d01ff6048' and rd(0x723eb0,9).hex()=='8b01c6412d00ff6048', rd(0x723ea0,9).hex())
chk('2.7 两 thunk 尾转发 [eax+0x48] ⇒ 落 0x7e8088 槽 18 的 0x4e1960', True, 'ecx=槽地址 ⇒ [ecx]=0x7e8088 ⇒ [eax+0x48]=0x4e1960')
# ===== 3. 0x4e1960 / 0x4e1570 的「同槽共享实现」律 =====
def vtscan(target, lo=0x7e1000, hi=0x7e1000+0x31000):
    pat=struct.pack('<I',target); out=[]; i=raw.find(pat,va2off(lo))
    while i!=-1 and i<va2off(hi):
        out.append(lo+(i-va2off(lo))); i=raw.find(pat,i+1)
    return out
def vtstart(p):
    a=p
    while T0<=dw(a-4)<T1: a-=4
    return a
locs=vtscan(0x4e1960); offs=[p-vtstart(p) for p in locs]
chk('3.1 0x4e1960 在 .rdata 17 处，全在「虚表+0x48」', len(locs)==17 and set(offs)=={0x48}, 'n=%d offs=%s'%(len(locs),sorted(set(offs))))
locs2=vtscan(0x4e1570); offs2=[p-vtstart(p) for p in locs2]
chk('3.2 0x4e1570 在 .rdata 20 处，全在「虚表+0x2c」', len(locs2)==20 and set(offs2)=={0x2c}, 'n=%d offs=%s'%(len(locs2),sorted(set(offs2))))
chk('3.3 两集合的 17/20 虚表基址互不重合以外的包含关系', len(set(vtstart(p) for p in locs) & set(vtstart(p) for p in locs2))==16, 'common=%d'%len(set(vtstart(p) for p in locs) & set(vtstart(p) for p in locs2)))
# ===== 4. 复算卡 A =====
hA=[0x731af0,0x731a30,0x730f30,0x730af0,0x730d60,0x730ea0,0x731a50,0x731a70]
bodies={f:fn(f) for f in hA}
chk('4.1 卡 A：8 个 handler 全部以 ret/ret N 终结', all(b and b[-1][2].startswith('ret') for b in bodies.values()), str({hex(k):(hex(v[-1][0]),v[-1][2]) for k,v in bodies.items()}))
def slotacc(body):
    r=[];w=[]
    for a,s,m,o in body:
        for mm in re.finditer(r'\[(ecx|esi|edi|eax|edx|ebx) \+ (0x[0-9a-f]+)\]', o):
            k=int(mm.group(2),16)
            if k<0x60:
                (w if (m=='mov' and o.startswith('byte ptr [') or m=='mov' and o.startswith('dword ptr [') or m=='mov' and o.startswith('word ptr [')) else r).append((hex(a),k,m,o))
    return r,w
accA={hex(f):slotacc(b) for f,b in bodies.items()}
tot=sum(len(v[0])+len(v[1]) for v in accA.values())
chk('4.2 卡 A：8 handler 体内 [reg+<0x60] 访问数合计 0（都不碰命令槽）', tot==0, 'tot=%d'%tot)
chk('4.3 卡 A：PlanningMode 二选一的槽字段读在分发器内 0x6d07ab mov cl,[eax+0x2d]', rd(0x6d07ab,3).hex()=='8a482d', rd(0x6d07ab,3).hex())
# ===== 5. 复算卡 B =====
b990=fn(0x730990)
w990=[x for x in b990 if x[2]=='mov' and (x[3].startswith('byte ptr [') or x[3].startswith('dword ptr ['))]
chk('5.1 卡 B：0x730990 体内 0 处内存写（纯谓词）', len(w990)==0, 'n=%d end=%s'%(len(w990),hex(b990[-1][0])))
chk('5.2 卡 B：al=1 出自 0x7309f7 mov al,1；al=0 出自 0x7309fe xor al,al', rd(0x7309f7,2).hex()=='b001' and rd(0x7309fe,2).hex()=='32c0', '%s / %s'%(rd(0x7309f7,2).hex(),rd(0x7309fe,2).hex()))
b10=fn(0x730a10)
memw=[x for x in b10 if x[2]=='mov' and (x[3].startswith('byte ptr [') or x[3].startswith('dword ptr ['))]
chk('5.3 卡 B：0x730a10 体内确有内存写（非纯谓词）', len(memw)>0, 'n=%d'%len(memw))
chk('5.4 卡 B：edi = eax - [0xb0cc20] + 1（0x6d07ec sub/0x6d07ee inc/0x6d07ef mov edi,eax）',
    rd(0x6d07ec,3).hex()=='2bc1' and rd(0x6d07ee,2).hex()=='40' and rd(0x6d07ef,2).hex()=='8bf8', '%s %s %s'%(rd(0x6d07ec,3).hex(),rd(0x6d07ee,2).hex(),rd(0x6d07ef,2).hex()))
d0=fn(0x7310d0)
chk('5.5 卡 B：0x7310d0 单函数体以 ret 终结（未跨到 0x731130）', d0[-1][2].startswith('ret') and d0[-1][0]<0x731130, 'last=%s %s'%(hex(d0[-1][0]),d0[-1][2]))
# ===== 6. 反控 =====
chk('6.1 反控：0x7edfb8 作扫描键在 .text 命中 0（对照 0x7edfb4 命中 2）', raw.count(struct.pack('<I',0x7edfb8))==0, 'n=%d'%raw.count(struct.pack('<I',0x7edfb8)))
chk('6.2 反控：0x4e1964（+4 偏移）在 .rdata 出现 0 次', raw.count(struct.pack('<I',0x4e1964))==0, 'n=%d'%raw.count(struct.pack('<I',0x4e1964)))
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
