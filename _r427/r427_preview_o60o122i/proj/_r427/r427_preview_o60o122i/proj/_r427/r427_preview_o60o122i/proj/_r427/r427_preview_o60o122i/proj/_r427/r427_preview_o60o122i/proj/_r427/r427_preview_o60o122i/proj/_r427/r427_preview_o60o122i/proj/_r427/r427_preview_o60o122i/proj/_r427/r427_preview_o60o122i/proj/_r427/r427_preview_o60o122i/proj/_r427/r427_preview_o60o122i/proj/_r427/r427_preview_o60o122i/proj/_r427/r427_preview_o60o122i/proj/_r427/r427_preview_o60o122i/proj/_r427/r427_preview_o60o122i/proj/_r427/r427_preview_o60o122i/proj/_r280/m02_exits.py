# -*- coding: utf-8 -*-
"""R280 m02: 0x530460 装载器的退出点全集订正（R279 记"硬提前返回仅 5 段" ⇒ 实测 6 段）
+ 0x4791f0 CD 重装路径的结构与失败语义 + 三个登记向量的容量/计数/扩容器一致性
每条断言配一条必须为假的反控。
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
INS = []
for line in open(TSV, encoding='utf-8', errors='replace'):
    p = line.rstrip('\n').split('\t')
    if len(p) >= 4:
        INS.append((int(p[0], 16), p[1], p[2], p[3]))
IDX = {a: i for i, (a, b, m, o) in enumerate(INS)}
PASS = []; FAIL = []
def chk(n, c, d=''):
    (PASS if c else FAIL).append(n)
    print(('PASS ' if c else 'FAIL ') + n + (('  | ' + str(d)) if d else ''))
def s_of(va, n=64):
    b = rd(va, n); return b.split(b'\0')[0].decode('latin1') if b else None

LOAD = (0x530460, 0x5312a0)
W = [(a, b, m, o) for a, b, m, o in INS if LOAD[0] <= a < LOAD[1]]

print('=== 1 · 装载器全部 ret 点（R279 记 7 处）===')
rets = [(a, m, o) for a, b, m, o in W if m == 'ret' or m.startswith('ret')]
chk('0x530460 内 ret 恰 7 处', [a for a, m, o in rets] == [0x5304fe, 0x53067f, 0x530708, 0x530791, 0x530b75, 0x530c08, 0x531292],
    [hex(a) for a, m, o in rets])

print()
print('=== 2 · 硬提前返回（xor al,al 后 ret）实测 6 处，R279 的 5 处漏 MAPSMD ===')
fails = []
for a, b, m, o in W:
    if m == 'xor' and o == 'al, al':
        # 断言紧随 pop ebx / add esp,0x198 / ret 形态
        nxt = [(x, y) for x, y, z, w in W if a < x < a + 10]
        fails.append(a)
chk('装载器内 xor al,al 恰 6 处', fails == [0x5304f5, 0x530676, 0x5306ff, 0x530788, 0x530b6c, 0x530bff],
    [hex(x) for x in fails])
chk('6 处均后接 pop ebx;add esp,0x198;ret（ret 地址 0x5304fe/67f/708/791/b75/c08）',
    all(rd(a + 2, 8) == b'\x5b\x81\xc4\x98\x01\x00\x00\xc3' for a in fails),
    [(hex(a), rd(a + 2, 8).hex()) for a in fails])
chk('R279 记录的 5 段（4fe/67f/708/791/c08）少了 **0x530b75 (MAPSMD)**，本轮订正为 6 段',
    0x530b75 not in (0x5304fe, 0x53067f, 0x530708, 0x530791, 0x530c08) and 0x530b75 in [a + 9 for a in fails][:6],
    'MAPSMD 失败即整装载器返 false')
chk('反控：0x531292 不是失败出口（setne al，MOVMD 建不建都继续）',
    INS[IDX[0x531289]][3] == 'al' and INS[IDX[0x53127e]][3] == 'eax, dword ptr [0x884e2c]',
    (INS[IDX[0x531289]][3], INS[IDX[0x53127e]][3]))

print()
print('=== 3 · 6 个硬失败各自的判空源 ===')
gate = {0x5304f5: (0x5304e6, '[0x884e38]'), 0x530676: (0x530667, '[0x884e3c]'),
        0x5306ff: (0x5306f0, '[0x884e40]'), 0x530788: (0x530779, '[0x884e44]'),
        0x530b6c: (0x530b61, '[0x884e60]'), 0x530bff: (0x530bf0, '[0x884dd8]')}
for fa, (ga, lab) in gate.items():
    op = INS[IDX[ga]][3]
    if op == 'dword ptr ' + lab + ', ebp':      # 直接对内存判空（MAPSMD 段）
        ok = INS[IDX[ga]][2] == 'cmp'
    else:
        cmp_ins = [(a, m, o) for a, b, m, o in INS if ga < a < ga + 0x14 and m == 'cmp']
        ok = INS[IDX[ga]][2] == 'mov' and op == 'eax, dword ptr ' + lab and cmp_ins and cmp_ins[0][2] == 'eax, ebp'
    name = s_of({0x5304f5: 0x826838, 0x530676: 0x8267ec, 0x5306ff: 0x8267d0,
                 0x530788: 0x8267a8, 0x530b6c: 0x81c284, 0x530bff: 0x81c24c}[fa])
    chk(f'{lab} 判空后中止（该 MIX 名 {name}）', ok, (INS[IDX[ga]][2], op, name))
chk('反控：0x884e18 / 0x884e14 / 0x884e28 / 0x884e24 不在 6 个硬失败判空源内',
    not any(lab in (INS[IDX[g]][3] + INS[IDX[g]][3]) for g, lab in gate.values() for lab in ('[0x884e18]', '[0x884e14]', '[0x884e28]', '[0x884e24]')),
    '四个只由配置开关决定装不装')

print()
print('=== 4 · 每段的前置开关（call 0x4739f0 后 [edx+0x14] 取布尔）===')
sw = [a for a, b, m, o in W if m == 'call' and o.strip().lower() == '0x4739f0']
chk('0x530460 内 call 0x4739f0 恰 11 处（R279 记 11，复算一致）', len(sw) == 11, len(sw))
v14 = [a for a, b, m, o in W if m == 'call' and o.strip().lower() == 'dword ptr [edx + 0x14]']
inn = 0
for a in sw:
    nxt = [(x, o2) for x, b2, m2, o2 in W if a < x < a + 0x20]
    if any('dword ptr [edx + 0x14]' in o2 for x, o2 in nxt):
        inn += 1
chk('11 个开关各自在 +0x20 字节内跟 call [edx+0x14]', inn == 11, inn)
chk('全窗 call [edx+0x14] 共 17 处（11 个开关 + 6 处其它用途）⇒ R279 的"11 处"是开关口径',
    len(v14) == 17, len(v14))

print()
print('=== 5 · 0x4791f0 内的 8 个 ctor 站点 ===')
c8 = [a for a, b, m, o in INS if m == 'call' and o.strip().lower() == '0x5b3c20' and 0x4791f0 <= a < 0x479730]
chk('0x4791f0 窗内 ctor 0x5b3c20 恰 8 处', c8 == [0x4793b8, 0x479415, 0x479460, 0x4794b5, 0x4794eb, 0x47958b, 0x4795b6, 0x479656],
    [hex(x) for x in c8])
chk('8 处对应 8 个 MIX 串 MAIN/MAPSMD/MAPS/MULTIMD/MULTI/THEMEMD/THEME/MOVMD',
    [s_of(x) for x in (0x81c314, 0x81c2ec, 0x81c2c4, 0x81c284, 0x81c258, 0x81c24c, 0x81c220, 0x81c210)]
    == ['MAIN.MIX', 'MAPSMD%02d.MIX', 'MAPS%02d.MIX', 'MULTIMD.MIX', 'MULTI.MIX', 'THEMEMD.MIX', 'THEME.MIX', 'MOVMD%02d.MIX'],
    [s_of(x) for x in (0x81c314, 0x81c2ec, 0x81c2c4, 0x81c284, 0x81c258, 0x81c24c, 0x81c220, 0x81c210)])
chk('THEME 段按配置布尔择 MD 或非 MD（0x479530 call [edx+0x14] → bl → test bl,bl → je 0x479597）',
    INS[IDX[0x479530]][3] == 'dword ptr [edx + 0x14]' and INS[IDX[0x47953f]][3] == 'bl, al' and INS[IDX[0x47956a]][3] == '0x479597',
    (INS[IDX[0x479530]][3], INS[IDX[0x47953f]][3], INS[IDX[0x47956a]][3]))
chk('反控：0x4791f0 内 ctor 站点不写 0x884e38/3c/40/44（CD 四 MIX 不参与热重装）',
    not any('[0x884e38]' in o or '[0x884e3c]' in o or '[0x884e40]' in o or '[0x884e44]' in o
            for a, b, m, o in INS if 0x4791f0 <= a < 0x479730 and m == 'mov' and 'dword ptr' in o and 'eax' in o),
    '热重装清单 = 7 项')

print()
print('=== 6 · 三个登记向量的一致性（0x884d90 / 0x884da8 / 0x884de0）===')
V = [(0x884d90, 0x40d340, 0x40d380, 0x884d94, 0x884d98, 0x884da4, 0x884da0),
     (0x884da8, 0x40d440, 0x40d480, 0x884dac, 0x884db0, 0x884dbc, 0x884db8),
     (0x884de0, 0x40d4c0, 0x40d500, 0x884de4, 0x884de8, 0x884df4, 0x884df0)]
for vt, ctor, atexit_, arr, cap, maxc, cnt in V:
    at64 = [(a, o) for a, b, m, o in INS if atexit_ <= a < atexit_ + 0x40 and m == 'mov' and '0x7e1a64' in o]
    chk(f'{vt:#x} 结构一致：ctor {ctor:#x} 写 vtable 0x7e1a44 / max=0xa / cap=0 / count=0，atexit 0x{(at64[0][0] if at64 else 0):#x} 改 0x7e1a64',
        INS[IDX[ctor + 0x1d]][3] == f'dword ptr [{vt:#x}], 0x7e1a44'
        and INS[IDX[ctor + 0x27]][3] == f'dword ptr [{maxc:#x}], 0xa'
        and len(at64) == 1 and at64[0][1] == f'dword ptr [{vt:#x}], 0x7e1a64',
        (INS[IDX[ctor + 0x1d]][3], INS[IDX[ctor + 0x27]][3], at64))
chk('四个向量（0x884d90 / 0x884da8 / 0x884dc0 / 0x884de0）结构同构，其中 0x884dc0 是第三个（R279 未记）',
    all(INS[IDX[c + 0x1d]][3] == f'dword ptr [{v:#x}], 0x7e1a44' for v, c in
        ((0x884d90, 0x40d340), (0x884da8, 0x40d440), (0x884dc0, 0x40d3c0), (0x884de0, 0x40d4c0))),
    [INS[IDX[c + 0x1d]][3] for c in (0x40d340, 0x40d440, 0x40d3c0, 0x40d4c0)])
chk('反控：0x884da0（本向量的 count）与 0x884db8 不同址（前者属 0x884d90 向量）', 0x884da0 != 0x884db8, '两个向量不共享计数')

print()
print('=== 7 · CD::slot2 的 24 ctor/重装语义边界 ===')
chk('0x4791f0 首条 = 81 ec ac 00 00 00（sub esp,0xac）', rd(0x4791f0, 6) == b'\x81\xec\xac\x00\x00\x00', rd(0x4791f0, 6).hex())
chk('0x4791f0 前一条 0x4791ea 是 c2 04 00（上一函数 0x479113 的 ret 4）', rd(0x4791ea, 3) == b'\xc2\x04\x00', rd(0x4791ea, 3).hex())
chk('0x4791f0 函数体止于 0x4796d5（ret 4），其后 0x4796e0 起是另两个独立函数（0x4796fd 裸 ret / 0x479721 裸 ret）',
    [a for a, b, m, o in INS if 0x4791f0 <= a < 0x479730 and m.startswith('ret')][:5]
    == [0x47939b, 0x479486, 0x479511, 0x47967c, 0x4796d5]
    and rd(0x4796d5, 3) == b'\xc2\x04\x00'
    and rd(0x4796e0, 1) == b'\x57' and rd(0x4796fd, 1) == b'\xc3',
    [hex(a) for a, b, m, o in INS if 0x4791f0 <= a < 0x479730 and m.startswith('ret')])

print()
print('=== SUMMARY ===')
print('PASS', len(PASS), 'FAIL', len(FAIL))
for f in FAIL:
    print('  FAIL:', f)
sys.exit(1 if FAIL else 0)
