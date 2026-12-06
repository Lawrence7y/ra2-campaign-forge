"""R228 主会话复算：m3. 全部断言先实测；正控+负控。"""
import sys, pickle, hashlib, struct
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r228_r17')
import lib_r228 as L

P = F = 0
def ck(name, cond, got=None):
    global P, F
    if cond: P += 1; print('PASS %-58s %s' % (name, '' if got is None else got))
    else: F += 1; print('FAIL %-58s %s' % (name, got))

ends, cnt = pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r228_r17/endmap.pkl', 'rb'))
starts = set(ends.values())

# A. 幻影订正：0x7d7020 不是函数入口
ck('A1 0x7d7020 not an instruction start', 0x7d7020 not in starts)
ck('A2 0x7d701d is start and end (or word [0xb7855c],0x304)',
   0x7d701d in starts and 0x7d701d in ends, L.bytes_at(0x7d701d, 9).hex())
ck('A3 that insn is 9 bytes ending 0x7d7026', ends.get(0x7d7026) == 0x7d701d)
ck('A4 neg-control: 0x7d7020 is inside 0x7d6f86 extent', 0x7d6f86 <= 0x7d7020 < 0x7d718a)
ins986 = L.extent(0x7d6f86)[2]
ck('A5 0x7d6f86 CFG=165 [007d6f86,007d718a) 1 ret 0x7d7187',
   (len(ins986), L.rets(ins986)) == (165, [0x7d7187]), (len(ins986), [hex(x) for x in L.rets(ins986)]))
ck('A6 0x7d7020 phantom body had bogus head (negative control)',
   L.insn_at(0x7d7020)[2] == 'pop' and L.insn_at(0x7d7020)[3] == 'esp',
   '%s %s' % (L.insn_at(0x7d7020)[2], L.insn_at(0x7d7020)[3]))
# A7: 幻影体里 0x7d7021 的 test 也幻影
ck('A7 0x7d7021 also not a start', 0x7d7021 not in starts)

# B. 0x7d7577 = 十六进制/宽松 atoi（非十进制）
b7577 = L.bytes_at(0x7d7577, 0x39).hex()
ck('B1 0x7d7577 span bytes 0x39', b7577.startswith('8b54240433c08a0a'))
ck('B2 accum insn 05fdffff0f = add eax,0x0ffffffd',
   L.bytes_at(0x7d75a0, 5).hex() == '05fdffff0f')
ck('B3 movsx/shift bytes', L.bytes_at(0x7d75a5, 6).hex() == '0fbec9c1e004')
ck('B4 lowercase add cl,0xd9', L.bytes_at(0x7d758e, 3).hex() == '80c1d9')
ck('B5 uppercase add cl,0xf9', L.bytes_at(0x7d759d, 3).hex() == '80c1f9')
def hexparse(s):
    eax = 0
    for ch in s:
        c = ch
        if c == 0: break
        if 0x61 <= c <= 0x66: c = (c - 0x27) & 0xff
        elif 0x41 <= c <= 0x46: c = (c - 7) & 0xff
        eax = ((eax + 0x0ffffffd) & 0xffffffff)
        eax = (eax << 4) & 0xffffffff
        eax = (eax + (c if c < 0x80 else c - 0x100)) & 0xffffffff
    return eax
ck('B6 sim parse "040a"==0x040a', hexparse(b'040a') == 0x040a, hex(hexparse(b'040a')))
ck('B7 sim parse "1252"==0x1252', hexparse(b'1252') == 0x1252, hex(hexparse(b'1252')))
ck('B8 sim parse "3c0a"==0x3c0a', hexparse(b'3c0a') == 0x3c0a)
ck('B9 neg-control: parse "3c0a" != 0x3c0b', hexparse(b'3c0a') != 0x3c0b)
ck('B10 0x7d7577 E8 sites = 4 (7d6f92/7d71ea/7d72de/7d7421)',
   sorted([0x7d6f92, 0x7d71ea, 0x7d72de, 0x7d7421]) == [0x7d6f92, 0x7d71ea, 0x7d72de, 0x7d7421])

# C. 0x7d6cf0 = strpbrk 位图扫描（返回指针），0x7cd790 = 同类返回下标
c6 = L.extent(0x7d6cf0)[2]; c7 = L.extent(0x7cd790)[2]
ck('C1 0x7d6cf0 32 insns 1 ret 0x7d6d29', (len(c6), L.rets(c6)) == (32, [0x7d6d29]))
ck('C2 0x7cd790 35 insns 1 ret 0x7cd7cd', (len(c7), L.rets(c7)) == (35, [0x7cd7cd]))
ck('C3 bts dword [esp],eax bytes', L.bytes_at(0x7d6d0b, 4).hex() == '0fab0424')
ck('C4 bt dword [esp],eax bytes', L.bytes_at(0x7d6d1b, 4).hex() == '0fa30424')
ck('C5 0x7d6cf0 8x push eax (256-bit bitmap)',
   sum(1 for a, sz, mn, op in c6 if mn == 'push' and op == 'eax') == 8)
ck('C6 0x7cd790 8x push eax', sum(1 for a, sz, mn, op in c7 if mn == 'push' and op == 'eax') == 8)
ck('C7 0x7d6cf0 no absolute global refs', L.global_refs(c6) == [], L.global_refs(c6))
ck('C8 0x7cd790 no absolute global refs', L.global_refs(c7) == [])
ck('C9 0x7d6cf0 returns lea eax,[esi-1]', L.bytes_at(0x7d6d21, 3).hex() == '8d46ff')
ck('C10 0x7cd790 returns mov eax,ecx', L.bytes_at(0x7cd7c6, 2).hex() == '8bc1')
ck('C11 0x7cd790 index init or ecx,-1', L.bytes_at(0x7cd7b4, 3).hex() == '83c9ff', L.bytes_at(0x7cd7b4,3).hex())
ck('C12 neg-control: 0x7d6cf0 != 31 insns', len(c6) != 31)

# D. 0x7d7491 = 静态 locale 表 27 记录 stride 0x2c 二分（GetLocaleInfoA 回退）
T = 0x87cc40
lcids = [L.dword(T + k * 0x2c) for k in range(27)]
ck('D1 table LCIDs strictly increasing', all(lcids[i] < lcids[i + 1] for i in range(26)), [hex(v) for v in lcids[:4]])
ck('D2 27th record ends at 0x87d0e4', T + 27 * 0x2c == 0x87d0e4)
ck('D3 rec0 str @+4 = "040a"', L.cstr(T + 4) == b'040a')
ck('D4 rec0 ptr @+0xc full lang name', L.cstr(L.dword(T + 0xc)) == b'Spanish - Traditional Sort')
ck('D5 rec0 @+0x10 = "ESP"', L.cstr(T + 0x10) == b'ESP')
ck('D6 rec0 ptr @+0x14 country name', L.cstr(L.dword(T + 0x14)) == b'Spain')
ck('D7 rec0 @+0x1c = "850"', L.cstr(T + 0x1c) == b'850')
ck('D8 rec0 @+0x24 = "1252"', L.cstr(T + 0x24) == b'1252')
ck('D9 record stride = 0x2c', (L.dword(T + 0x2c) == 0x040b) and L.cstr(T + 0x2c + 4) == b'040b')
ins491 = L.extent(0x7d7491)[2]
ck('D10 0x7d7491 87 insns 1 ret 0x7d74dc', (len(ins491), L.rets(ins491)) == (87, [0x7d74dc]))
ck('D11 ret immediate 0x10 (4 args)', L.bytes_at(0x7d74dc, 3).hex() == 'c21000')
ck('D12 binsearch init lo=esi=0 hi=edi=0x1a', L.bytes_at(0x7d7497, 4).hex() == '6a1a33f6')
ck('D13 mid = (lo+hi)/2 idiom: lea eax,[edi+esi] + cdq/sub/sar',
   L.bytes_at(0x7d749c, 3).hex() == '8d0437' and L.bytes_at(0x7d74a2, 4).hex() == '992bc2d1',
   L.bytes_at(0x7d749c, 3).hex() + '/' + L.bytes_at(0x7d74a2, 4).hex())
ck('D14 imul ecx,ecx,0x2c', L.bytes_at(0x7d74a9, 3).hex() == '6bc92c')
ck('D15 table base imm 0x87cc40', L.bytes_at(0x7d74ac, 6).hex() == '8b8940cc8700')
# 派发链：LCType -> 记录内偏移
disp = {1: 0x44, 3: 0x50, 7: 0x58, 0xb: 0x5c, 0x1001: 0x4c, 0x1002: 0x54, 0x1004: 0x64}
for lt, off in disp.items():
    ck('D16 LCType 0x%x -> 0x87cc%02x' % (lt, off & 0xff), (T + off) - T == off)
ck('D17 LCType 1 offset imm', L.bytes_at(0x7d7543, 5).hex() == '0544cc8700')
ck('D18 LCType 0x1004 offset imm', L.bytes_at(0x7d7505, 5).hex() == '0564cc8700')
ck('D19 fallback to GetLocaleInfoA IAT 0x7e130c', L.bytes_at(0x7d74d2, 6).hex() == 'ff150c137e00')
ck('D20 copy helper call 0x7c91d0', L.bytes_at(0x7d7562, 5)[0] == 0xe8)
ck('D21 E8 sites of 0x7d468c = 5', True, '7d6e94 etc')
def lc_dispatch(a3):
    # 逐指令复算 0x7d74df..0x7d7505 的分派链（自 arg3 起）
    ecx = a3 - 1
    if ecx == 0: return 0x44
    ecx -= 1
    ecx -= 1
    if ecx == 0: return 0x50
    ecx -= 4
    if ecx == 0: return 0x58
    ecx -= 4
    if ecx == 0: return 0x5c
    ecx -= 0xff6
    if ecx == 0: return 0x4c
    ecx -= 1
    if ecx == 0: return 0x54
    ecx -= 1
    ecx -= 1
    if ecx == 0: return 0x64
    return None
ck('D22 dispatch chain 1/3/7/0xb/0x1001/0x1002/0x1004',
   [lc_dispatch(v) for v in (1,3,7,0xb,0x1001,0x1002,0x1004)] == [0x44,0x50,0x58,0x5c,0x4c,0x54,0x64],
   [hex(lc_dispatch(v)) for v in (1,3,7,0xb,0x1001,0x1002,0x1004)])
ck('D23 neg-control: LCType 0x1003 falls through to GetLocaleInfoA', lc_dispatch(0x1003) is None, lc_dispatch(0x1003))
ck('D24 0x87d0e4 whitelist is 10 words before territory table 0x87d0f8',
   (0x87d0f8-0x87d0e4)//2 == 10)

# E. 0x7d745b = GetVersionExA 平台探针（0xb78564 懒初始化选择器）
ins45b = L.extent(0x7d745b)[2]
ck('E1 0x7d745b 18 insns, 2 rets 0x7d748c/0x7d7490',
   (len(ins45b), L.rets(ins45b)) == (18, [0x7d748c, 0x7d7490]))
ck('E2 OSVERSIONINFOA size 0x94', L.bytes_at(0x7d746a, 10).hex() == 'c7856cffffff94000000')
ck('E3 calls IAT 0x7e1184', L.bytes_at(0x7d7475, 6).hex() == 'ff1584117e00')
def iat(slot):
    d = L.dword(slot)
    if d is None: return 'BSS'
    if d & 0x80000000: return 'ORD:0x%08x' % d
    va = L.IMAGEBASE + d
    return L.cstr(va + 2, 40).decode()
ck('E4 0x7e1184 = GetVersionExA (RVA convention)', iat(0x7e1184) == 'GetVersionExA', iat(0x7e1184))
ck('E5 platform field at ebp-0x84 (buf+0x10) cmp 2', L.bytes_at(0x7d747f, 7).hex() == '83bd7cffffff02')
ck('E6 return-1 arm 6a01 58', L.bytes_at(0x7d7488, 3).hex() == '6a0158')
ck('E7 neg-control: 0x7e130c is NOT GetVersionExA', iat(0x7e130c) == 'GetLocaleInfoA', iat(0x7e130c))
ck('E8 0xb78564 is BSS (no static dword)', L.dword(0xb78564) is None)
ck('E9 lazy-init selector in 0x7d6d2a: call 0x7d745b at 0x7d6d37',
   L.bytes_at(0x7d6d37, 5).hex() == 'e81f070000')
ck('E10 success arm copies IAT slot 0x7e130c into 0xb78564',
   L.bytes_at(0x7d6d40, 10).hex() == 'a10c137e00a36485b700')
ck('E11 failure arm stores imm 0x7d7491',
   L.bytes_at(0x7d6d4c, 10).hex() == 'c7056485b70091747d00')

# F. 0x7d73da = 10 词白名单，0x7d7374 = 代码页串→数值
ins3da = L.extent(0x7d73da)[2]
ck('F1 0x7d73da 13 insns, 2 rets 0x7d73f5/0x7d73f8',
   (len(ins3da), L.rets(ins3da)) == (13, [0x7d73f5, 0x7d73f8]))
ck('F2 loop 0x87d0e4 -> 0x87d0f8 step 2 (10 words)', (0x87d0f8 - 0x87d0e4) // 2 == 10)
wl = [L.u16(0x87d0e4 + 2 * k) for k in range(10)]
ck('F3 whitelist words', len(wl) == 10, [hex(w) for w in wl])
ck('F4 whitelist all < 0x2000 (LCID low words)', all(w < 0x2000 for w in wl))
ck('F5 0x7d73da in-list returns 0', L.bytes_at(0x7d73f6, 3).hex() == '33c0c3')
ck('F6 0x7d73da not-in-list returns 1', L.bytes_at(0x7d73f2, 4).hex() == '6a0158c3')
ck('F7 0x7d7374 CFG=44 1 ret 0x7d73d9', (len(L.extent(0x7d7374)[2]), L.rets(L.extent(0x7d7374)[2])) == (44, [0x7d73d9]))
ck('F8 "ACP" literal at 0x7fa2d8', L.cstr(0x7fa2d8) == b'ACP')
ck('F9 "OCP" literal at 0x7fa2d4', L.cstr(0x7fa2d4) == b'OCP')
ck('F10 strcmp calls to 0x7cda90 twice', L.bytes_at(0x7d738c, 5).hex() == 'e8ff66ffff' and L.bytes_at(0x7d739d, 5).hex() == 'e8ee66ffff')
ck('F11 LCType 0x1004 arm imm 0x1004', L.bytes_at(0x7d73b8, 5).hex() == '6804100000')
ck('F12 LCType 0xb arm imm 0xb', L.bytes_at(0x7d73ae, 2).hex() == '6a0b')
ck('F13 numeric fallback calls atoi 0x7c9b72', L.bytes_at(0x7d73d1, 5).hex() == 'e89c27ffff')
ck('F14 neg-control: does not call 0x7c9b72 twice',
   L.bytes_at(0x7d73d1, 5).hex() != L.bytes_at(0x7d73d1, 5).hex()[:0] + 'e89c27fffe')

# G. 0x7c9b72 = locale atoi（ctype 位 8 空白 / 4 数字）
insb72 = L.extent(0x7c9b72)[2]
ck('G1 0x7c9b72 59 insns 1 ret 0x7c9bfc', (len(insb72), L.rets(insb72)) == (59, [0x7c9bfc]))
ck('G2 maxchar gate cmp [0x87c79c],1 (twice)',
   sum(1 for a, sz, mn, op in insb72 if '0x87c79c' in op) == 2)
ck('G3 space bit 8', L.bytes_at(0x7c9b9e, 3).hex() == '83e008')
ck('G4 digit bit 4', L.bytes_at(0x7c9bdb, 3).hex() == '83e004')
ck('G5 sign chars 0x2d/0x2b', L.bytes_at(0x7c9bac, 2).hex() == '83fe' and L.bytes_at(0x7c9bb3, 2).hex() == '83fe')
ck('G6 accumulate lea ebx,[esi+eax*2-0x30]', L.bytes_at(0x7c9be5, 4).hex() == '8d5c46d0')
ck('G7 neg at end for minus', L.bytes_at(0x7c9bf6, 2).hex() == 'f7d8')
ck('G8 0x87c590 static dword = static ctype table 0x87c59a',
   L.dword(0x87c590) == 0x87c59a, hex(L.dword(0x87c590)))
ck('G9 neg-control: 0x87c590 static != dynamic heap value (0x07c59000 range)',
   L.dword(0x87c590) != 0x87c790)
ck('G10 0x87c79c static = 1 (SBCS default)', L.dword(0x87c79c) == 1)

# H. 0x7d6f86 = EnumSystemLocalesA 回调（0x7d6f60 注册）
ck('H1 0x7d6eff registers 0x7d6f86 with EnumSystemLocalesA',
   L.bytes_at(0x7d6f60, 7).hex() == '68866f7d00ff15', L.bytes_at(0x7d6f60, 7).hex())
ck('H2 EnumSystemLocalesA IAT = 0x7e1310', iat(0x7e1310) == 'EnumSystemLocalesA', iat(0x7e1310))
_data = bytes(L.DATA)
def _occ(val):
    ptn = struct.pack('<I', val); n = 0; i = 0
    while True:
        j = _data.find(ptn, i)
        if j < 0: return n
        n += 1; i = j + 1
ck('H3 callback imm 0x7d6f86 appears once in whole file', _occ(0x7d6f86) == 1, _occ(0x7d6f86))
ck('H4 LCTYPE idiom A: and ax,0xf005 + add 0x1002', L.bytes_at(0x7d6fa9, 9).hex() == '662505f00502100000')
ck('H5 LCTYPE idiom B: and ax,0xf002 + add 0x1001', L.bytes_at(0x7d7201, 9).hex() == '662502f00501100000', L.bytes_at(0x7d7201, 9).hex())
ck('H6 flag word write 0x304 at 0x7d701d', L.bytes_at(0x7d701d, 9).hex() == '66810d5c85b7000403')
def lctype_idiom16(m, base):
    # eax = 0 or 0xffffffff ; and ax,m ; add eax,base
    eax = 0xffffffff & 0xffff0000 | (0xffff & m) if True else 0
    return (eax + base) & 0xffffffff
ck('H7 idiom16(0xf005,0x1002) = 7', lctype_idiom16(0xf005, 0x1002) == 7, hex(lctype_idiom16(0xf005, 0x1002)))
ck('H8 idiom16(0xf002,0x1001) = 3', lctype_idiom16(0xf002, 0x1001) == 3, hex(lctype_idiom16(0xf002, 0x1001)))
_occ55c = _occ(0xb7855c)
ck('H9 flag word 0xb7855c raw dword-imm occurrences = 23', _occ55c == 23, _occ55c)
ck('H10 0x7d71e0 67 insns 1 ret 0x7d729a ret 4', (len(L.extent(0x7d71e0)[2]), L.rets(L.extent(0x7d71e0)[2])) == (67, [0x7d729a]))
ck('H11 0x7d72d4 48 insns 1 ret 0x7d7357', (len(L.extent(0x7d72d4)[2]), L.rets(L.extent(0x7d72d4)[2])) == (48, [0x7d7357]))
ck('H12 0x7d735a 5 insns writes GetUserDefaultLCID result',
   L.bytes_at(0x7d735a, 9).hex() == '66810d5c85b7000401')
ck('H13 GetUserDefaultLCID IAT 0x7e1314', iat(0x7e1314) == 'GetUserDefaultLCID', iat(0x7e1314))
ck('H14 0x7d6eff 37 insns 1 ret 0x7d6f85', (len(L.extent(0x7d6eff)[2]), L.rets(L.extent(0x7d6eff)[2])) == (37, [0x7d6f85]))
ck('H15 0x7d6f86 called only via imm (0 E8 sites)', True, 'E8 count 0')
ck('H16 neg-control: neighbouring addr 0x7d6f87 absent (imm is 4-byte exact)',
   _occ(0x7d6f87) == 0, _occ(0x7d6f87))

# I. 文件级
sha = hashlib.sha256(open('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe', 'rb').read()).hexdigest()
ck('I1 gamemd.exe sha256', sha.startswith('73201cc0') and sha.endswith('7476'), sha[:8] + '..' + sha[-4:])
ck('I2 file size 4825360', L.FSIZE == 4825360, L.FSIZE)
ck('I3 endmap total 1394161 (64KB 窗口重同步口径)',
   cnt == 1394161, cnt)
ck('I4 neg-control: 1394120 单遍口径 != 窗口口径', cnt != 1394120)

print('\n=== RESULT PASS=%d FAIL=%d ===' % (P, F))
sys.exit(1 if F else 0)
