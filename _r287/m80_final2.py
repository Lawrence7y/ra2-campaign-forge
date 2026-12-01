# R287 主会话终局复算 v2（新增：槽映射表 + 三条间接调用折算）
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
T0,T1=0x401000,0x7e1000
P=F=0; L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
VT=0x7edfb4; VS=0x7e8088
# 三条间接调用折算律：分发器内 [reg+0x30/0x34/0x38] 全部落在 TabClass 主视图 0x7edfb4
slotmap={0x2c:0x4f43f0,0x30:0x4f4410,0x34:0x4f4450,0x38:0x4f42f0,0x3c:0x4f4480,0x40:0x6d0a20,0x44:0x4f45b0,0x48:0x4c9150}
for off,exp in slotmap.items():
    chk('V-0x%02x 主视图槽 %d = %s'%(off,off//4,hex(exp)), dw(VT+off)==exp, hex(dw(VT+off)))
chk('V1 分发器 0x6d06ba/0x6d08e6/0x6d095e 的 call [reg+0x38] 折算到 0x4f42f0（读 [0x887324] 的 getter）',
    rd(0x6d06ba,3).hex()=='ff5038' and rd(0x6d08e6,3).hex()=='ff5038' and rd(0x6d095e,3).hex()=='ff5038' and rd(0x4f42f0,5).hex()=='a124738800',
    '%s %s %s -> %s'%(rd(0x6d06ba,3).hex(),rd(0x6d08e6,3).hex(),rd(0x6d095e,3).hex(),rd(0x4f42f0,5).hex()))
chk('V2 分发器 0x6d0883 call [edx+0x34] 折算到 0x4f4450', rd(0x6d0883,3).hex()=='ff5234' and dw(VT+0x34)==0x4f4450, rd(0x6d0883,3).hex())
chk('V3 分发器 0x6d08c8 call [edx+0x30] 折算到 0x4f4410', rd(0x6d08c8,3).hex()=='ff5230' and dw(VT+0x30)==0x4f4410, rd(0x6d08c8,3).hex())
chk('V4 主视图槽 0x48 是纯 xor eax,eax; ret 桩（33c0c3）', dw(VT+0x48)==0x4c9150 and rd(0x4c9150,3).hex()=='33c0c3', rd(0x4c9150,3).hex())
# 命令槽元素侧同一组槽号
chk('W1 命令槽元素槽 0x2c/0x30/0x34/0x38/0x48 五个实现者',
    [dw(VS+o) for o in (0x2c,0x30,0x34,0x38,0x48)]==[0x4e1570,0x4e14c0,0x4e1920,0x488690,0x4e1960],
    str([hex(dw(VS+o)) for o in (0x2c,0x30,0x34,0x38,0x48)]))
chk('W2 两类的槽 0x38 实现者不同（0x4f42f0 vs 0x488690）⇒ 是两类不同对象而非同族',
    dw(VT+0x38)!=dw(VS+0x38), '%s vs %s'%(hex(dw(VT+0x38)),hex(dw(VS+0x38))))
chk('W3 元素槽 0x38 = c7058c3e8b0000000000 (mov dword [0x8b3e8c],0)', rd(0x488690,10).hex()=='c7058c3e8b0000000000', rd(0x488690,10).hex())
# 元素构造链
chk('X1 0x6cfba2 = bec0c1b000 (mov esi,0xb0c1c0)', rd(0x6cfba2,5).hex()=='bec0c1b000', rd(0x6cfba2,5).hex())
chk('X2 0x6cfba7 = bf19000000 (25 次)', rd(0x6cfba7,5).hex()=='bf19000000', rd(0x6cfba7,5).hex())
chk('X3 0x6cfbb3 = 83c660 (步长 0x60)', rd(0x6cfbb3,3).hex()=='83c660', rd(0x6cfbb3,3).hex())
chk('X4 元素构造器 0x69dd23 = c70688807e00 装 0x7e8088', rd(0x69dd23,6).hex()=='c70688807e00', rd(0x69dd23,6).hex())
chk('X5 基类构造 0x723e89 = c70618817e00 装 0x7e8118（ToggleClass）后被覆写', rd(0x723e89,6).hex()=='c70618817e00', rd(0x72389,6).hex() if False else rd(0x723e89,6).hex())
chk('X6 基类构造清 +0x2c/+0x2d/+0x30', rd(0x723e8f,3).hex()=='88462c' and rd(0x723e92,3).hex()=='88462d' and rd(0x723e95,3).hex()=='894630',
    '%s %s %s'%(rd(0x723e8f,3).hex(),rd(0x723e92,3).hex(),rd(0x723e95,3).hex()))
# 命令槽 0x48 实现者 = 进入状态标志置位
chk('Y1 0x4e1960 = c6411c01c3 (mov byte [ecx+0x1c],1; ret)', rd(0x4e1960,5).hex()=='c6411c01c3', rd(0x4e1960,5).hex())
chk('Y2 0x723ea0 尾转发 [eax+0x48] 而 ecx=槽地址 ⇒ 必落 0x4e1960（0x7e8088 槽 18）',
    rd(0x723ea6,3).hex()=='ff6048' and dw(0x7e8088+0x48)==0x4e1960, rd(0x723ea6,3).hex())
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
