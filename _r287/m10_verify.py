# R287 主会话复算：命令槽元素类身份（ShapeButtonClass / vtable 0x7e8088）、[vtbl+0x48] 实现者、
# 0x723ea0/0x723eb0 9 字节 thunk、0x2d 与 0x1c 两个状态字节
import pefile, capstone, struct, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
print('SHA256', hashlib.sha256(raw).hexdigest(), 'SIZE', len(raw))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def backed(va):
    t=sec_of(va); return t is not None and (va-t[1])<t[4]
def rd(va,n):
    assert backed(va) and backed(va+n-1),'unbacked %08x'%va
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
T0,T1=0x401000,0x401000+0x3e0000
P=F=0; LOG=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; LOG.append('PASS %s | %s'%(n,ex))
    else: F+=1; LOG.append('FAIL %s | %s'%(n,ex))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
# ---- A. 命令槽元素类身份 ----
col=dw(0x7e8088-4)
sig,offv,cdo,ptd,pcd=[dw(col+4*i) for i in range(5)]
chk('A1 0x7e8088 前导 COL == 0x7fffb8', col==0x7fffb8, hex(col))
chk('A2 COL.offset == 0', offv==0, str(offv))
chk('A3 pTD 指向 .?AVShapeButtonClass@@', cstr(ptd+8)=='.?AVShapeButtonClass@@', cstr(ptd+8))
chd=[dw(pcd+4*i) for i in range(4)]
chk('A4 CHD numBase == 5', chd[2]==5, str(chd[2]))
bases=[]
for i in range(chd[2]):
    bco=dw(chd[3]+4*i); btd=dw(bco)
    m,p,vd=struct.unpack('<iii',rd(bco+8,12))
    bases.append((cstr(btd+8),m,p,vd))
chk('A5 五个基类名与顺序', [b[0] for b in bases]==['.?AVShapeButtonClass@@','.?AVToggleClass@@','.?AVControlClass@@','.?AVGadgetClass@@','.?AVLinkClass@@'], str([b[0] for b in bases]))
chk('A6 五个基类 mdisp 全 0', all(b[1]==0 for b in bases), str([b[1] for b in bases]))
# ---- B. vtable 槽数 ----
n=0
while T0<=dw(0x7e8088+4*n)<T1: n+=1
chk('B1 0x7e8088 代码槽数 == 35', n==35, 'n=%d first_noncode@%s=%s'%(n,hex(0x7e8088+4*n),hex(dw(0x7e8088+4*n))))
chk('B2 槽 0x48 (零基槽 18) == 0x4e1960', dw(0x7e8088+0x48)==0x4e1960, hex(dw(0x7e8088+0x48)))
chk('B3 槽 0x2c (零基槽 11) == 0x4e1570', dw(0x7e8088+0x2c)==0x4e1570, hex(dw(0x7e8088+0x2c)))
# ---- C. [vtbl+0x48] 实现者字节 ----
b=rd(0x4e1960,5)
chk('C1 0x4e1960 == c6 41 1c 01 c3', b.hex()=='c6411c01c3', b.hex())
ins=dec(0x4e1960,0x4e1966)
chk('C2 0x4e1960 是 mov byte [ecx+0x1c],1; ret', [x[2:4] for x in ins]==[('mov','byte ptr [ecx + 0x1c], 1'),('ret','')], str([x[2:4] for x in ins]))
# ---- D. 0x723ea0 / 0x723eb0 thunk 9 字节 ----
ba=rd(0x723ea0,9); bb=rd(0x723eb0,9)
chk('D1 0x723ea0 == 8b01c6412d01ff6048', ba.hex()=='8b01c6412d01ff6048', ba.hex())
chk('D2 0x723eb0 == 8b01c6412d00ff6048', bb.hex()=='8b01c6412d00ff6048', bb.hex())
chk('D3 两 thunk 仅第 5 字节 (imm8) 不同', ba[:4]==bb[:4] and ba[5:]==bb[5:] and ba[4]==1 and bb[4]==0, '%s vs %s'%(ba.hex(),bb.hex()))
ia=dec(0x723ea0,0x723ea9)
chk('D4 0x723ea0 指令序列 = mov eax,[ecx] / mov byte [ecx+0x2d],1 / jmp [eax+0x48]',
    [(x[2],x[3]) for x in ia]==[('mov','eax, dword ptr [ecx]'),('mov','byte ptr [ecx + 0x2d], 1'),('jmp','dword ptr [eax + 0x48]')],
    str([(x[2],x[3]) for x in ia]))
# ---- E. 槽构造器装表 ----
ce=dec(0x69dcf0,0x69dd30)
first=[x for x in ce if x[2]=='mov' and x[3].startswith('dword ptr [esi], 0x')]
chk('E1 0x69dcf0 首条装表 = mov [esi],0x7e8088', bool(first) and '0x7e8088' in first[0][3], str(first[:1]))
# ---- F. 反控：0x4e1960 作为 dword 在 .rdata 出现的虚表数 ----
pat=struct.pack('<I',0x4e1960)
cnt=0; locs=[]
a=0x7e1000
while a<0x7e1000+0x31000:
    if raw[va2off(a):va2off(a)+4]==pat: cnt+=1; locs.append(hex(a))
    a+=4
chk('F1 反控 0x4e1960 在 .rdata 出现次数 >=1 且含 0x7e80d0', cnt>=1 and '0x7e80d0' in locs, 'n=%d %s'%(cnt,locs))
pat2=struct.pack('<I',0x7edfac)
h2=[]; i=raw.find(pat2,va2off(T0))
while i!=-1 and i<va2off(T1):
    h2.append(hex(T0+(i-va2off(T0)))); i=raw.find(pat2,i+1)
chk('F2 反控 0x7edfac 在 .text 原始命中 == 2 (0x5be9d3/0x6cfe70)', h2==['0x5be9d3','0x6cfe70'], str(h2))
pat3=struct.pack('<I',0x7e8088)
h3=[]; i=raw.find(pat3,va2off(T0))
while i!=-1 and i<va2off(T1):
    h3.append(hex(T0+(i-va2off(T0)))); i=raw.find(pat3,i+1)
chk('F3 0x7e8088 在 .text 原始命中数', len(h3)>0, 'n=%d %s'%(len(h3),h3))
print('\n'.join(LOG))
print('TOTAL PASS=%d FAIL=%d'%(P,F))
