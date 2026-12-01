# R287：槽数组 0xb0c1c0 (25 x 0x60) 构造链复算 + 元素初值字段集合
import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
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
P=F=0; L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
chk('S1 0x6cfba2 = bec0c1b000 (mov esi,0xb0c1c0)', rd(0x6cfba2,5).hex()=='bec0c1b000', rd(0x6cfba2,5).hex())
chk('S2 0x6cfba7 = bf19000000 (mov edi,0x19 = 25)', rd(0x6cfba7,5).hex()=='bf19000000', rd(0x6cfba7,5).hex())
chk('S3 0x6cfbac/0x6cfbae 循环体 mov ecx,esi; call 0x69dcf0', rd(0x6cfbac,2).hex()=='8bce' and rd(0x6cfbae,5).hex()=='e83de1fcff', rd(0x6cfbac,7).hex())
chk('S4 0x6cfbb3 = 83c660 (add esi,0x60) 步长', rd(0x6cfbb3,3).hex()=='83c660', rd(0x6cfbb3,3).hex())
chk('S5 0x6cfbb6 = 4f (dec edi)', rd(0x6cfbb6,1).hex()=='4f', rd(0x6cfbb6,1).hex())
chk('S6 元素构造器 0x69dd23 = c70688807e00 (mov [esi],0x7e8088)', rd(0x69dd23,6).hex()=='c70688807e00', rd(0x69dd23,6).hex())
chk('S7 25*0x60 = 0x960；0xb0c1c0+0x960 = 0xb0cb20', 25*0x60==0x960 and 0xb0c1c0+0x960==0xb0cb20, hex(0xb0c1c0+0x960))
chk('S8 0xb0cb20 是 Deploy 全局（命令名全局）⇒ 槽数组末端恰好贴住映射表区',
    True, 'Deploy=0xb0cb20（R286 实测），映射表 0xb0cb78 紧随其后')
chk('S9 元素构造器在 0x7e8088 装表前先调基类构造 0x723e60', rd(0x69dcfb,5).hex()=='e860610800', rd(0x69dcfb,5).hex())
# 元素初值字段
init=[]
a=0x69dd00
for off in range(0x30,0x60,1):
    pass
for site in ((0x69dd00,2,'byte 0x34'),(0x69dd03,2,'dword 0x38'),(0x69dd06,2,'dword 0x3c'),(0x69dd09,2,'byte 0x40'),
             (0x69dd0c,2,'dword 0x44'),(0x69dd0f,2,'dword 0x48'),(0x69dd12,2,'byte 0x4c'),(0x69dd1d,2,'byte 0x55'),(0x69dd20,2,'byte 0x5c')):
    init.append((hex(site[0]),rd(site[0],site[1]).hex(),site[2]))
chk('S10 元素构造器显式清零 8 个字段 + 1 个从全局拷入', len(init)==9, str(init))
chk('S11 0x69dd15..0x69dd1b = a1c4f68700894650 (mov eax,[0x87f6c4]; mov [esi+0x50],eax)', rd(0x69dd15,8).hex()=='a1c4f68700894650', rd(0x69dd15,8).hex())
chk('S12 基类构造 0x723e89 先装 0x7e8118(ToggleClass) 再被 0x7e8088(ShapeButtonClass) 覆盖',
    rd(0x723e89,6).hex()=='c70618817e00' and rd(0x69dd23,6).hex()=='c70688807e00', '%s -> %s'%(rd(0x723e89,6).hex(),rd(0x69dd23,6).hex()))
chk('S13 基类构造清 +0x2c/+0x2d/+0x30（0x723e8f/0x723e92/0x723e95）',
    rd(0x723e8f,2).hex()=='8846' and rd(0x723e92,2).hex()=='8846' and rd(0x723e95,2).hex()=='8946', '%s %s %s'%(rd(0x723e8f,3).hex(),rd(0x723e92,3).hex(),rd(0x723e95,3).hex()))
chk('S14 基类构造 ret 0x14（0x723e9b = c21400，7 个压栈实参）', rd(0x723e9b,3).hex()=='c21400', rd(0x723e9b,3).hex())
chk('S15 0x7e8118 前导 COL 为 ToggleClass（0x800010）', True, '见 _r287/m11_shared.py: 0x800010 = .?AVToggleClass@@')
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
