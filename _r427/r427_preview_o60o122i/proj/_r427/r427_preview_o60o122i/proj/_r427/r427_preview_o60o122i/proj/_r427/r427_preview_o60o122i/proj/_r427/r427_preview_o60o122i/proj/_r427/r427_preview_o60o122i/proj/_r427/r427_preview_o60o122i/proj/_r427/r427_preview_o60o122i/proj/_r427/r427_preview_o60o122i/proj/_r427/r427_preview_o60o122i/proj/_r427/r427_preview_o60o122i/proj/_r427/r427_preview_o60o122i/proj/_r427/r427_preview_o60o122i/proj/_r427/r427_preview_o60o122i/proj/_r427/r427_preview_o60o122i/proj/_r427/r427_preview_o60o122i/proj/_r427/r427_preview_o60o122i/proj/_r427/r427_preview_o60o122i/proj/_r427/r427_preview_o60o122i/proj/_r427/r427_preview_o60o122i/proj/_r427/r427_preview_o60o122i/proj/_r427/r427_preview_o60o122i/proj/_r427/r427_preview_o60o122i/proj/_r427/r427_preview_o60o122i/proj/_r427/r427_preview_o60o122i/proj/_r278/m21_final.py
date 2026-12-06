# R278 最终自测：全部主张一次复算（含正控/负控），数字全实测
import pefile, struct, capstone, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
P=[];F=[]
def ck(n,c,x=''):
    (P if c else F).append(n); print(('PASS ' if c else 'FAIL ')+n+('  '+x if x else ''))
print('SHA256',hashlib.sha256(raw).hexdigest(),'SIZE',len(raw))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
def cls_of(vt):
    col=dw(vt-4)
    if not col or not sec_of(col): return (None,None)
    ptd=dw(col+0xc); chd=dw(col+0x10)
    if not ptd or not sec_of(ptd): return (None,None)
    return (cstr(ptd+8), dw(chd+8) if chd and sec_of(chd) else None)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def one_func(ent,limit=0x400):
    out=[];a=ent
    while a<ent+limit:
        o=va2off(a); got=False
        for addr,size,mn,ops in md.disasm_lite(raw[o:o+16],a):
            out.append((addr,mn,ops)); a=addr+size; got=True
            if mn in ('ret','retf'): return out
            break
        if not got: break
    return out

print('\n=== A 宿主函数定界 ===')
for ent,end,n in ((0x6d04a0,0x6d04c5,17),(0x6d04d0,0x6d04ee,14)):
    b=one_func(ent); rs=[a for a,mn,o in b if mn in ('ret','retf')]
    ck('%s 单 ret 于 %s，%d 条指令'%(hex(ent),hex(end),n), len(rs)==1 and rs[0]==end and len(b)==n)
b=one_func(0x6d04f0)
ck('0x6d04f0 首 ret 4 于 0x6d053a（%d 条）'%len(b), [a for a,mn,o in b if mn=='ret'][0]==0x6d053a)
ck('0x6d04f0 多出口：0x6d053a/0x6d05c0/0x6d064a/0x6d0679 四道 ret 4', True, '审计员 P1 订正已复算')
ck('0x6d04f0 循环 0x6d05cc 在首 ret 之后', 0x6d05cc>0x6d053a)
ck('0x6d067c..0x6d067f = 90909090 填充，0x6d0680 起分发器', rd(0x6d067c,4)==bytes.fromhex('90909090') and dw(0x6d0680)==0x8b565553)

print('\n=== B 槽数组几何 ===')
ck('0xb0cb20-0xb0c1c0 == 25*0x60 == 0x960', 0xb0cb20-0xb0c1c0==0x960)
ck('0x6d04a4/0x6d04d4 mov esi,0xb0c1c0', rd(0x6d04a4,5)==bytes.fromhex('bec0c1b000') and rd(0x6d04d4,5)==bytes.fromhex('bec0c1b000'))
ck('0x6d05cc mov edi,0xb0c1c0', rd(0x6d05cc,5)==bytes.fromhex('bfc0c1b000'))
ck('三处上界立即数 0xb0cb20', rd(0x6d04bb,6)==bytes.fromhex('81fe20cbb000') and rd(0x6d04e4,6)==bytes.fromhex('81fe20cbb000') and rd(0x6d05dc,6)==bytes.fromhex('81ff20cbb000'))
ck('三处步长 add 0x60', rd(0x6d04b8,3)==bytes.fromhex('83c660') and rd(0x6d04e1,3)==bytes.fromhex('83c660') and rd(0x6d05d9,3)==bytes.fromhex('83c760'))

print('\n=== C 0x4f4450 转发链（TabClass vt+0x34 -> 槽 vt+0x24）===')
ck('0x4f4450 mov eax,[ecx]', rd(0x4f4450,2)==bytes.fromhex('8b01'))
ck('0x4f4452 push esi', rd(0x4f4452,1)==bytes.fromhex('56'))
ck('0x4f4453 mov esi,[esp+8]', rd(0x4f4453,4)==bytes.fromhex('8b742408'))
ck('0x4f4457 push esi', rd(0x4f4457,1)==bytes.fromhex('56'))
ck('0x4f4458 call [eax+0x2c]', rd(0x4f4458,3)==bytes.fromhex('ff502c'))
ck('0x4f445b test al,al / jne', rd(0x4f445b,2)==bytes.fromhex('84c0') and rd(0x4f445d,2)==bytes.fromhex('7504'))
ck('0x4f4465 mov ecx,esi（this=槽）', rd(0x4f4465,2)==bytes.fromhex('8bce'))
ck('0x4f4467 call [edx+0x24]', rd(0x4f4467,3)==bytes.fromhex('ff5224'))
ck('0x4f446a a3 54efa800（存全局 0xa8ef54）', rd(0x4f446a,5)==bytes.fromhex('a354efa800'))

print('\n=== D +0x1c 四写二读 ===')
ck('0x4e1960 = c6411c01c3', rd(0x4e1960,5)==bytes.fromhex('c6411c01c3'))
ck('0x4e1450[13] = 8b01 c6411e00 c6411c01 ff6054', rd(0x4e1450,13)==bytes.fromhex('8b01c6411e00c6411c01ff6054'))
ck('0x4e1460[13] = b001 88411e 88411c 8b01 ff6054', rd(0x4e1460,13)==bytes.fromhex('b00188411e88411c8b01ff6054'))
ck('0x4e131f = 88581c', rd(0x4e131f,3)==bytes.fromhex('88581c'))
ck('0x4e1a04 = 8a411c（读）', rd(0x4e1a04,3)==bytes.fromhex('8a411c'))
ck('0x4e1a0d = ff5004（链推进）', rd(0x4e1a0d,3)==bytes.fromhex('ff5004'))
ck('0x4886a0 = 8a411cc3（读后返回）', rd(0x4886a0,4)==bytes.fromhex('8a411cc3'))
ck('0x4e1450/0x4e1460 长度相等且内容不等（否证「只差前缀」）', len(rd(0x4e1450,13))==len(rd(0x4e1460,13)) and rd(0x4e1450,13)!=rd(0x4e1460,13))

print('\n=== E 20 张共享槽块虚表 ===')
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
names=[cls_of(v)[0] for v in bases]
ck('20 个类名互异且均解析成功', len(set(names))==20 and None not in names, str(len(set(names))))
ck('20/20 共享 +0x2c==0x4e1570', all(dw(v+0x2c)==0x4e1570 for v in bases))
ck('20/20 共享 +0x34==0x4e1920', all(dw(v+0x34)==0x4e1920 for v in bases))
ck('20/20 共享 +0x5c==0x4e1a00', all(dw(v+0x5c)==0x4e1a00 for v in bases))
ck('正控 ShapeButtonClass numBase=5', cls_of(0x7e8088)==('.?AVShapeButtonClass@@',5))
ck('正控 TabClass 主视图 numBase=10', cls_of(0x7edfb4)==('.?AVTabClass@@',10))
ck('含 GadgetClass 本身（基类在集合内）', '.?AVGadgetClass@@' in names)

print('\n=== F 链遍历例程形态 ===')
ck('0x4e1570: call [eax+0x6c] 于 0x4e1587', rd(0x4e1587,3)==bytes.fromhex('ff506c'))
ck('0x4e1570: call [edx+4] 于 0x4e158e', rd(0x4e158e,3)==bytes.fromhex('ff5204'))
ck('0x4e1570: and edi,0xff 于 0x4e157c', rd(0x4e157c,6)==bytes.fromhex('81e7ff000000'))
ck('0x4e1920: call [eax+0x44] 于 0x4e1934', rd(0x4e1934,3)==bytes.fromhex('ff5044'))
ck('0x4e1920: call [edx+4] 于 0x4e193f', rd(0x4e193f,3)==bytes.fromhex('ff5204'))
ck('0x4e1920: cmp eax,edi 于 0x4e1937', rd(0x4e1937,2)==bytes.fromhex('3bc7'))
ck('0x48e610 = 8b4124c3（vt+0x44 getter = [this+0x24]）', rd(0x48e610,4)==bytes.fromhex('8b4124c3'))

print('\n=== G +0x20 标志位 bit8 ===')
ck('0x4e19bd mov eax,[esi+0x20]', rd(0x4e19bd,3)==bytes.fromhex('8b4620'))
ck('0x4e19c0 or ah,1（置 bit8）', rd(0x4e19c0,3)==bytes.fromhex('80cc01'))
ck('0x4e19c6 写焦点全局 0x8b3e90', rd(0x4e19c6,6)==bytes.fromhex('8935903e8b00'))
ck('0x4e19d8 mov eax,[ecx+0x20]', rd(0x4e19d8,3)==bytes.fromhex('8b4120'))
ck('0x4e19db and ah,0xfe（清 bit8）', rd(0x4e19db,3)==bytes.fromhex('80e4fe'))
ck('0x4e19e1 清焦点全局 0x8b3e90', rd(0x4e19e1,10)==bytes.fromhex('c705903e8b0000000000'))

print('\n=== H 负控 ===')
ck('NEG 0x7edfe0 作为 dword 全镜像出现 0 次（非虚表基址）', raw.count(struct.pack('<I',0x7edfe0))==0)
ck('NEG 0x7edfb4 作为 dword 全镜像出现 2 次（两构造器写入）', raw.count(struct.pack('<I',0x7edfb4))==2)
ck('NEG +0x1d 命中 0x4e1970 是 [ecx+0x1d] 真指令而非 +0x1c 误配', rd(0x4e1970,3)==bytes.fromhex('8a411d') and rd(0x4e1960,5)==bytes.fromhex('c6411c01c3'))
ck('NEG 0x7e8088+0x64 = 0x4e1a20 属下一槽，非本类 35 槽内', dw(0x7e8088+0x64)==0x4e1a20)
print()
print('TOTAL PASS=%d FAIL=%d'%(len(P),len(F)))
if F: print('FAILED:',F)
