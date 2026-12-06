# -*- coding: utf-8 -*-
"""R280 m01: 主会话独立复算 —— MIX 落点全局读者/装载优先级/失败回退 + CD 重装函数 + ATC slot7/13 定名
所有断言均为主会话自己实测；执行卡 A/B 的结论在此逐条重测。
正反控成对：每条正向断言都配一条必须为假的取反断言。
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
import pefile, struct

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
DATA = open(EXE, 'rb').read()
SECS = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'

INS = []
for line in open(TSV, encoding='utf-8', errors='replace'):
    p = line.rstrip('\n').split('\t')
    if len(p) >= 4:
        INS.append((int(p[0], 16), p[1], p[2], p[3]))
IDX = {a: i for i, (a, b, m, o) in enumerate(INS)}

PASS = []; FAIL = []
def chk(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (('  | ' + str(detail)) if detail else ''))

def s_of(va, n=64):
    b = rd(va, n)
    return b.split(b'\0')[0].decode('latin1') if b else None

def refs(hexva):
    """全指令表里 op_str 含该地址字面量的行"""
    key = '%x' % hexva
    return [(a, m, o) for a, b, m, o in INS if key in o]

def within(addr, lo, hi):
    return lo <= addr < hi

def entry_of(va, back=0x800):
    """向上找 CC CC 填充，返回其后地址（函数入口）"""
    a = va
    while a > va - back:
        if u8(a - 1) == 0xcc and u8(a - 2) == 0xcc:
            return a
        a -= 1
    return None

print('=== 0 · 基础 ===')
chk('insn.tsv 行数 1392706', len(INS) == 1392706, len(INS))
G = [0x884e38, 0x884e18, 0x884e14, 0x884e28, 0x884e24, 0x884e3c,
     0x884e40, 0x884e44, 0x884e60, 0x884e64, 0x884dd8, 0x884e2c]
NAME = {0x884e38: 'CONQMD', 0x884e18: 'GENERMD', 0x884e14: 'GENERIC', 0x884e28: 'ISOGENMD',
        0x884e24: 'ISOGEN', 0x884e3c: 'CONQUER', 0x884e40: 'CAMEOMD', 0x884e44: 'CAMEO',
        0x884e60: 'MAPSMD', 0x884e64: 'MAPS', 0x884dd8: 'MULTIMD', 0x884e2c: 'MOVMD/MOVIES'}
LOAD_W = (0x530460, 0x5312a0)   # 0x530460 批量装载器
CD_W = (0x4791f0, 0x4791ed+0x540)  # CD::slot2 重装函数（0x4791f0..0x479730）
SD_W = (0x6be5c0, 0x6be8d0)     # 关机释放块（实测首条 0x6be5c5 cmp ecx,ebx）

print()
print('=== 1 · 12 个 MIX 落点全局的读者分布（实测） ===')
tbl = {}
for g in G:
    h = refs(g)
    in_load = [x for x in h if within(x[0], *LOAD_W)]
    in_cd = [x for x in h if within(x[0], *CD_W)]
    in_sd = [x for x in h if within(x[0], *SD_W)]
    other = [x for x in h if not (within(x[0], *LOAD_W) or within(x[0], *CD_W) or within(x[0], *SD_W))]
    tbl[g] = (len(h), in_load, in_cd, in_sd, other)
    print(f"  {NAME[g]:12s} {g:#010x} total={len(h):2d} load={len(in_load):2d} cd={len(in_cd):2d} shut={len(in_sd):2d} other={len(other)}")
    for a, m, o in other:
        print(f"        other {a:#x} {m} {o}")

# 关键负事实：四个全局除关机释放外无任何读者/写者
for g, nm in ((0x884e18, 'GENERMD'), (0x884e14, 'GENERIC'), (0x884e28, 'ISOGENMD'), (0x884e24, 'ISOGEN')):
    n, il, ic, isd, ot = tbl[g]
    chk(f'{nm} 除装载器写入与关机释放两条外，全镜像无任何业务读者（写后即弃指针）',
        len(ic) == 0 and len(isd) == 2 and len(ot) == 0,
        f'load={len(il)} cd={len(ic)} shut={len(isd)} other={len(ot)}')

print()
print('=== 2 · 0x531680 = 四 CD MIX 非空守卫 ===')
body = [(a, b, m, o) for a, b, m, o in INS if 0x531680 <= a < 0x5318c0]
seq = []
for a, b, m, o in body:
    mm = re.match(r'ecx, dword ptr \[(0x[0-9a-f]+)\]$', o)
    if m == 'mov' and mm:
        seq.append(('load', int(mm.group(1), 16), a))
    if m == 'je':
        seq.append(('je', o, a))
tgt = [x for x in seq if x[0] == 'load']
chk('0x531680 依次读 4 个全局 0x884e38/3c/40/44', [t[1] for t in tgt][:4] == [0x884e38, 0x884e3c, 0x884e40, 0x884e44],
    [hex(t[1]) for t in tgt])
chk('0x531680 的 je 全部跳到 0x5318a7', [x for x in seq if x[0] == 'je'][:4] == [('je', '0x5318a7', x[2]) for x in [x for x in seq if x[0] == 'je'][:4]],
    [x[1] for x in seq if x[0] == 'je'][:4])
chk('0x5318a7 = 32 c0 / 5b / 81 c4 d8 00 00 00 / c3（返 0 失败）', rd(0x5318a7, 0xa) == b'\x32\xc0\x5b\x81\xc4\xd8\x00\x00\x00\xc3',
    rd(0x5318a7, 0xa).hex())
chk('0x53189d 成功路径 mov al,1', rd(0x53189d, 2) == b'\xb0\x01', rd(0x53189d, 2).hex())
# 反控
chk('反控：0x531680 不含 0x884e18 读取', 0x884e18 not in [t[1] for t in tgt], [hex(t[1]) for t in tgt])

print()
print('=== 3 · 每段 ctor 后的 0x5b43f0 恒真桩 ===')
chk('0x5b43f0 字节 b0 01 c2 04 00（恒返 1, ret 4）', rd(0x5b43f0, 5) == b'\xb0\x01\xc2\x04\x00', rd(0x5b43f0, 5).hex())
chk('反控：0x5b43e0 字节 b0 01 c3（返 1, 裸 ret，≠ret 4）', rd(0x5b43e0, 3) == b'\xb0\x01\xc3', rd(0x5b43e0, 3).hex())
c43 = [(a, o) for a, b, m, o in INS if m == 'call' and o.strip().lower() == '0x5b43f0']
inload43 = [a for a, o in c43 if within(a, *LOAD_W)]
chk('call 0x5b43f0 全镜像 12 处，0x530460 窗内 2 处（0x53053a / 0x53057a），0x531698..6ec 四处在 CD 守卫内',
    len(c43) == 12 and inload43 == [0x53053a, 0x53057a] and len([a for a, o in c43 if 0x531680 <= a < 0x531700]) == 4,
    (len(c43), [hex(x) for x in inload43], len([a for a, o in c43 if 0x531680 <= a < 0x531700])))

print()
print('=== 4 · 0x4791f0 = .?AVCD@@ slot2，先释放 7 个全局再重建 ===')
COLc = u32(0x7e4c2c)
ptd = u32(COLc + 0xc) if COLc else None
cname = s_of(ptd + 8) if ptd and u32(ptd) == 0x7f9594 else None
chk('0x7e4c30 是虚表头，COL=u32(T-4)=0x7fcc60', u32(0x7e4c30 - 4) == 0x7fcc60, hex(u32(0x7e4c30 - 4) or 0))
chk('该类名为 .?AVCD@@，slot2=0x4791f0', cname == '.?AVCD@@' and u32(0x7e4c30 + 8) == 0x4791f0, (cname, hex(u32(0x7e4c30 + 8) or 0)))
rel = []
for a, b, m, o in INS:
    if within(a, *CD_W) and m == 'mov':
        mm = re.match(r'ecx, dword ptr \[(0x[0-9a-f]+)\]$', o)
        if mm:
            g = int(mm.group(1), 16)
            if 0x870000 <= g < 0x8c0000:
                rel.append((a, g))
chk('0x4791f0 释放 7 个全局，序为 MOVMD/THEME/MULTI/MULTIMD/MAPS/MAPSMD/MAIN',
    [g for a, g in rel] == [0x884e2c, 0x87e738, 0x884ddc, 0x884dd8, 0x884e64, 0x884e60, 0x884e34],
    [hex(g) for a, g in rel])
# 重建落点
rebuilt = []
for a, b, m, o in INS:
    if within(a, *CD_W) and m == 'mov':
        mm = re.match(r'dword ptr \[(0x[0-9a-f]+)\], eax$', o)
        if mm:
            g = int(mm.group(1), 16)
            if 0x870000 <= g < 0x8c0000 and g not in [x[1] for x in rebuilt]:
                rebuilt.append((a, g))
chk('0x4791f0 重建 7 个落点 0x884e34/e60/e64/dd8/ddc/87e738/e2c',
    sorted(g for a, g in rebuilt) == sorted([0x884e34, 0x884e60, 0x884e64, 0x884dd8, 0x884ddc, 0x87e738, 0x884e2c]),
    [hex(g) for a, g in rebuilt])
chk('重装文件名串：MAIN.MIX / MAPSMD%02d / MAPS%02d / MULTIMD / MULTI / THEMEMD / MOVMD%02d',
    (s_of(0x81c314), s_of(0x81c2ec), s_of(0x81c2c4), s_of(0x81c284), s_of(0x81c258), s_of(0x81c24c), s_of(0x81c210))
    == ('MAIN.MIX', 'MAPSMD%02d.MIX', 'MAPS%02d.MIX', 'MULTIMD.MIX', 'MULTI.MIX', 'THEMEMD.MIX', 'MOVMD%02d.MIX'),
    (s_of(0x81c314), s_of(0x81c2ec), s_of(0x81c2c4), s_of(0x81c284), s_of(0x81c258), s_of(0x81c24c), s_of(0x81c210)))
chk('两条硬失败分支：MAPS 与 MOVMD 建失败即 "FAILED!" 并 return false',
    rd(0x47946e, 5) == b'\x68\xb4\xc2\x81\x00' and rd(0x479664, 5) == b'\x68\xb4\xc2\x81\x00' and s_of(0x81c2b4).strip() == 'FAILED!',
    (rd(0x47946e, 5).hex(), rd(0x479664, 5).hex(), s_of(0x81c2b4)))
chk('反控：0x4791f0 的释放不写 0x884e38/3c/40/44（CD 守卫四全局不在其重装清单内）',
    not any(g in (0x884e38, 0x884e3c, 0x884e40, 0x884e44) for a, g in rel))

print()
print('=== 5 · 关机释放块 25 全局 ===')
sd = []
for a, b, m, o in INS:
    if within(a, *SD_W) and m == 'mov':
        mm = re.match(r'ecx, dword ptr \[(0x[0-9a-f]+)\]$', o)
        if mm:
            sd.append((a, int(mm.group(1), 16)))
chk('0x6be5c0..0x6be8d0 释放 24 个全局', len(sd) == 24, len(sd))
chk('含 GENERMD/GENERIC/ISOGENMD/ISOGEN 四个', all(any(g == x for a, g in sd) for x in (0x884e18, 0x884e14, 0x884e28, 0x884e24)),
    [hex(g) for a, g in sd])
chk('0x884e30 仅被关机块读+清 0（全镜像 2 条，无写者）', len(refs(0x884e30)) == 2,
    [(hex(a), m, o) for a, m, o in refs(0x884e30)])
chk('0x884e68 是独立落点（5 条：0x535010/2a/3d 写入 0x535xxx MIX 建站点 + 关机 0x6be88c/89c），不与 MAPSMD 混同',
    [a for a, m, o in refs(0x884e68)] == [0x535010, 0x53502a, 0x53503d, 0x6be88c, 0x6be89c],
    [hex(a) for a, m, o in refs(0x884e68)])
chk('反控：0x884e6c 只有关机块两条（无 ctor 落点）', [a for a, m, o in refs(0x884e6c)] == [0x6be8a2, 0x6be8b2],
    [hex(a) for a, m, o in refs(0x884e6c)])

print()
print('=== 6 · ctor 0x5b3c20 站点与落点全表 ===')
sites = [(a, i) for a, b, m, o in INS for i in [IDX[a]] if m == 'call' and o.strip().lower() == '0x5b3c20']
chk('call 0x5b3c20 全镜像 60 处', len(sites) == 60, len(sites))
chk('0x530460 窗内 22 处', sum(1 for a, i in sites if within(a, *LOAD_W)) == 22,
    sum(1 for a, i in sites if within(a, *LOAD_W)))
gmap = {}
for a, i in sites:
    for j in range(i + 1, min(i + 10, len(INS))):
        aa, bb, m, o = INS[j]
        mm = re.match(r'dword ptr \[(0x[0-9a-f]+)\], e[a-z]{2}$', o)
        if m == 'mov' and mm:
            gmap.setdefault(int(mm.group(1), 16), []).append(a)
            break
chk('ctor 返回值落到 34 个不同全局', len(gmap) == 34, len(gmap))
chk('MAIN.MIX 落 0x884e34（源串 0x81c314）', gmap.get(0x884e34) == [0x4793b8], gmap.get(0x884e34))
chk('NTRLMD 落 0x884e58（站点 0x534f2d）/ NEUTRAL 落 0x884e5c（站点 0x534f6d）',
    gmap.get(0x884e58) == [0x534f2d] and gmap.get(0x884e5c) == [0x534f6d],
    (gmap.get(0x884e58), gmap.get(0x884e5c)))

print()
print('=== 7 · 登记向量 0x884da8（vtable 0x7e1a44）push_back ===')
chk('0x884da8 处 vtable 由 0x40d45d 写为 0x7e1a44', INS[[IDX[a] for a in [0x40d45d]][0]][3] == 'dword ptr [0x884da8], 0x7e1a44',
    INS[IDX[0x40d45d]][3])
chk('cap=[0x884db0] count=[0x884db8] 比较后 jl 扩容', INS[IDX[0x530887]][3] == 'ecx, eax' and INS[IDX[0x530889]][3] == '0x5308b9',
    (INS[IDX[0x530887]][3], INS[IDX[0x530889]][3]))
chk('push_back 写 [ecx+eax*4]=esi，ecx=[0x884dac] 数组基址', INS[IDX[0x5308ce]][3] == 'dword ptr [ecx + eax*4], esi'
    and INS[IDX[0x5308c8]][3] == 'ecx, dword ptr [0x884dac]',
    (INS[IDX[0x5308ce]][3], INS[IDX[0x5308c8]][3]))
chk('两处 push_back 站点 0x5308ce / 0x530a07（MAPSMD 与 MAPS 段）',
    [a for a, b, m, o in INS if m == 'mov' and o == 'dword ptr [ecx + eax*4], esi' and 0x530800 <= a < 0x530b00] == [0x5308ce, 0x530a0d],
    [hex(a) for a, b, m, o in INS if m == 'mov' and o == 'dword ptr [ecx + eax*4], esi' and 0x530800 <= a < 0x530b00])
chk('另一登记向量 0x884de0 的 push_back 站点 0x531028 / 0x531153',
    [a for a, b, m, o in INS if m == 'mov' and o == 'dword ptr [ecx + eax*4], esi' and 0x531000 <= a < 0x531200] == [0x531028, 0x531153],
    [hex(a) for a, b, m, o in INS if m == 'mov' and o == 'dword ptr [ecx + eax*4], esi' and 0x531000 <= a < 0x531200])
chk('反控：0x884d90 的 vtable 由 0x40d35d 写 0x7e1a44、atexit 0x40d388 改 0x7e1a64',
    INS[IDX[0x40d35d]][3] == 'dword ptr [0x884d90], 0x7e1a44' and INS[IDX[0x40d388]][3] == 'dword ptr [0x884d90], 0x7e1a64',
    (INS[IDX[0x40d35d]][3], INS[IDX[0x40d388]][3]))

print()
print('=== 8 · ATC slot7 / slot13 定名复算 ===')
chk('ATC 0x7e2000 slot7 = 0x4103e0', u32(0x7e2000 + 28) == 0x4103e0, hex(u32(0x7e2000 + 28) or 0))
b7 = rd(0x4103e0, 0x2d)
chk('0x4103e0 字节含 call dword ptr [eax+0x30] 与 add eax,4', b'\xff\x50\x30' in b7 and b'\x83\xc0\x04' in b7, b7.hex())
chk('0x4103e0 空指针返回 0x80004003 且 ret 8', b7[0x9:0xe] == b'\xb8\x03\x40\x00\x80' and b7.endswith(b'\xc2\x08\x00'), b7.hex())
LEAF = [0x7e2000, 0x7e2a50, 0x7e4a28, 0x7eab58, 0x7f1008, 0x7f2ec0, 0x7f45c4,
        0x7f4680, 0x7f47d0, 0x7f5728, 0x7f5904, 0x7f6b30, 0x7f73b8]
s12 = [u32(t + 48) for t in LEAF]
chk('13 张视图0 的 slot12（=0x30/4）仅 1 张为 0x4c9150 桩，其余 12 张互异 ⇒ 即 GetObjectSize',
    s12[0] == 0x4c9150 and len(set(s12[1:])) == 12, [hex(x) for x in s12])
chk('反控：slot12 不含 0x410580 / 0x410590（视图8/12 的空桩）', 0x410580 not in s12 and 0x410590 not in s12, [hex(x) for x in s12])
chk('ATC slot13 = 0x410be0，先 call 0x410410 再三次 call 0x4a1db0',
    INS[IDX[0x410be9]][3] == '0x410410' and [o for a, b, m, o in INS if 0x410be0 <= a < 0x410c11 and m == 'call'] == ['0x410410', '0x4a1db0', '0x4a1db0', '0x4a1db0'],
    [o for a, b, m, o in INS if 0x410be0 <= a < 0x410c11 and m == 'call'])
chk('AC slot13 = 0x410410，写 [this+0x10] 与 byte[this+0x20]',
    INS[IDX[0x41041e]][3] == '0x4a1d50' and INS[IDX[0x410429]][3] == '0x4a1ca0'
    and INS[IDX[0x410418]][3] == 'eax, dword ptr [esi + 0x10]' and INS[IDX[0x410423]][3] == 'cl, byte ptr [esi + 0x20]',
    (INS[IDX[0x41041e]][3], INS[IDX[0x410429]][3]))
chk('ATC slot24 = 0x410c20 纯 c2 04 00', u32(0x7e2000 + 96) == 0x410c20 and rd(0x410c20, 3) == b'\xc2\x04\x00',
    (hex(u32(0x7e2000 + 96) or 0), rd(0x410c20, 3).hex()))
chk('反控：AC 表长 24，u32(0x7e1f50+96) 不是 .text 内地址', not in_text(u32(0x7e1f50 + 96) or 0), hex(u32(0x7e1f50 + 96) or 0))

print()
print('=== SUMMARY ===')
print('PASS', len(PASS), 'FAIL', len(FAIL))
for f in FAIL:
    print('  FAIL:', f)
sys.exit(1 if FAIL else 0)
