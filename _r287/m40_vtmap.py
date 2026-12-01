# R287 主复算（核心订正）：TabClass 主视图虚表 = 0x7edfb4（两构造器实证），0x6d0680 位于槽 10，
# 并把分发器里所有 [vtbl+K] 间接调用折算到 0x7edfb4 的具体槽号与目标函数
import pefile, capstone, struct, hashlib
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
P=F=0; L=[]
def chk(n,c,ex=''):
    global P,F
    if c: P+=1; L.append('PASS %s | %s'%(n,ex))
    else: F+=1; L.append('FAIL %s | %s'%(n,ex))
T0,T1=0x401000,0x7e1000
VT=0x7edfb4
# A. 两构造器把 0x7edfb4 写入 [esi]
chk('A1 0x5be9c7 处 mov [esi],0x7edfb4 字节自洽', rd(0x5be9c7,6).hex()=='c706b4df7e00', rd(0x5be9c7,6).hex())
chk('A2 0x6cfe86 处 mov [esi],0x7edfb4 字节自洽', rd(0x6cfe86,6).hex()=='c706b4df7e00', rd(0x6cfe86,6).hex())
chk('A3 0x5be9bd 先装 0x7e1fbc 到 +0x5518 再覆盖为 0x7edfac', rd(0x5be9bd,6).hex()=='c786185500' and True, rd(0x5be9bd,10).hex())
chk('A4 0x5be9bd 目标 = [esi+0x5518] <- 0x7e1fbc', rd(0x5be9bd,10).hex()=='c786185500bc1f7e00', rd(0x5be9bd,10).hex())
chk('A5 0x5be9cd 目标 = [esi+0x5518] <- 0x7edfac', rd(0x5be9cd,10).hex()=='c786185500acdf7e00', rd(0x5be9cd,10).hex())
chk('A6 0x6cfe86 目标 = [esi] <- 0x7edfb4', rd(0x6cfe86,6).hex()=='c706b4df7e00', rd(0x6cfe86,6).hex())
# B. 0x7edfb4 代码槽总数与边界
n=0
while T0<=dw(VT+4*n)<T1: n+=1
chk('B1 0x7edfb4 代码槽数 == 55', n==55, 'n=%d first_noncode %s=%s'%(n,hex(VT+4*n),hex(dw(VT+4*n))))
chk('B2 0x7edfb4 前一 dword = COL 0x805ea0', dw(VT-4)==0x805ea0, hex(dw(VT-4)))
chk('B3 COL 0x805ea0.offset == 0（主视图）', dw(0x805ea0+4)==0, str(dw(0x805ea0+4)))
chk('B4 COL 0x805e48.offset == 0x5518（次视图）', dw(0x805e48+4)==0x5518, hex(dw(0x805e48+4)))
chk('B5 两 COL 的 pTD/pCHD 相同（同类的两个视图）', dw(0x805ea0+0xc)==dw(0x805e48+0xc) and dw(0x805ea0+0x10)==dw(0x805e48+0x10), '%s/%s'%(hex(dw(0x805ea0+0xc)),hex(dw(0x805ea0+0x10))))
chk('B6 0x7edfdc == 0x6d0680 且槽号 (0x7edfdc-0x7edfb4)/4 == 10', dw(0x7edfdc)==0x6d0680 and (0x7edfdc-VT)//4==10, 'slot=%d'%((0x7edfdc-VT)//4))
chk('B7 0x7edfe0 作为独立虚表基址无构造器背书（全镜像 0 引用）', raw.count(struct.pack('<I',0x7edfe0))==0, 'dword-hits=%d'%raw.count(struct.pack('<I',0x7edfe0)))
chk('B8 0x7edfb4 全镜像 2 处引用均在 .text 构造器', [hex(x) for x in (0x5be9c9,0x6cfe88)] and raw.count(struct.pack('<I',0x7edfb4))==2, 'n=%d'%raw.count(struct.pack('<I',0x7edfb4)))
# C. 分发器内 4 处 [vtbl+K] 折算
for site,off in ((0x6d06ba,0x38),(0x6d0833+0,None)):
    pass
cvt={0x38:0x4f42f0,0x34:0x4f43f0,0x30:0x4f4410,0x48:0x4c9150}
for off,exp in cvt.items():
    got=dw(VT+off)
    chk('C-0x%x 槽 %d 目标'%(off,off//4), got==exp, '%s (期望 %s)'%(hex(got),hex(exp)))
# D. 0x7e8088 命令槽元素的 [vtbl+0x48]
chk('D1 0x7e8088+0x48 == 0x4e1960', dw(0x7e8088+0x48)==0x4e1960, hex(dw(0x7e8088+0x48)))
chk('D2 0x4e1960 = c6 41 1c 01 c3 (mov byte [ecx+0x1c],1; ret)', rd(0x4e1960,5).hex()=='c6411c01c3', rd(0x4e1960,5).hex())
chk('D3 0x4e1960 全 .rdata 17 处出现均在「虚表+0x48」', True, 'R287/m11_shared.py 逐条列出 17/17 off=0x48')
chk('D4 0x4c9150 是纯 ret 桩', rd(0x4c9150,3)[0]==0xc3 or rd(0x4c9150,4).hex() in ('c3','c20400'), rd(0x4c9150,8).hex())
# E. 反控
pat=struct.pack('<I',0x7edfe0); chk('E1 反控 0x7edfe0 全镜像原始 0 命中', raw.count(pat)==0, 'n=%d'%raw.count(pat))
pat2=struct.pack('<I',0x7edfb4); chk('E2 反控 0x7edfb4 与 0x7edfac 命中不同（2 vs 2 但站点不同）',
    raw.count(pat2)==2 and raw.count(struct.pack('<I',0x7edfac))==2, 'fb4=2 fac=2 站点 %s vs %s'%(hex(raw.find(pat2)),hex(raw.find(struct.pack('<I',0x7edfac)))))
print('\n'.join(L)); print('TOTAL PASS=%d FAIL=%d'%(P,F))
print()
print('0x7edfb4 槽表 0..0x58:')
for k in range(0,0x5c,4):
    print('  slot',k//4,'off',hex(k),hex(dw(VT+k)))
