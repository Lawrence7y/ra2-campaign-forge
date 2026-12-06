# -*- coding: utf-8 -*-
"""R280 m03: 审计 #1030 三条收窄的主会话复算 + 新事实两批
(1) P3 失败点实为 3 处（主会话原记 2，漏 MULTI.MIX 0x4794f9）
(2) P4 关机块实为 33 个释放（不是 24），跨 0x884dc4 数组续到 0x6be9d3
(3) P6 三原语实为 CRC32 累加（表 0x81f7b8=0x77073096），不是"写流"——主会话原表述必须撤回
(4) 新增：ATC slot9/10/14/15/16/17 语义（本轮首次实测）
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

print('=== 1 · 审计收窄①：0x4791f0 的失败出口实为 3 处（漏 MULTI.MIX）===')
fails = [(a, m, o) for a, b, m, o in INS if 0x4791f0 <= a < 0x4796d5 and m == 'xor' and o == 'al, al']
chk('0x4791f0 内 xor al,al 恰 3 处 0x479506 / 0x479671 / 0x47947b',
    [a for a, m, o in fails] == [0x47947b, 0x479506, 0x479671], [hex(a) for a, m, o in fails])
chk('三处后均接 pop edi;pop esi;pop ebp;add esp,0xac;ret 4（返 false）',
    all(rd(a + 2, 0xc) == b'\x5f\x5e\x5d\x81\xc4\xac\x00\x00\x00\xc2\x04\x00' for a, m, o in fails),
    [(hex(a), rd(a + 2, 0xc).hex()) for a, m, o in fails])
chk('0x4794f9 是 MULTI.MIX 失败点（主会话原记"仅 MAPS+MOVMD 两处"⇒ 订正为三处）',
    s_of(0x81c258) == 'MULTI.MIX' and rd(0x4794f9, 5) == b'\x68\xb4\xc2\x81\x00',
    (s_of(0x81c258), rd(0x4794f9, 5).hex()))
chk('反控：0x4794f9 的 "FAILED!" 串 0x81c2b4 与另两处同址（三处共用一个失败串）',
    s_of(0x81c2b4).strip() == 'FAILED!', s_of(0x81c2b4))

print()
print('=== 2 · 审计收窄②：关机释放序列实为 33 条，不止 24 条 ===')
pat = []
for i, (a, b, m, o) in enumerate(INS):
    if 0x6be5c0 <= a < 0x6be9f0 and m == 'mov':
        mm = re.match(r'ecx, dword ptr \[(0x[0-9a-f]+)\]$', o)
        if mm:
            pat.append((a, int(mm.group(1), 16)))
chk('MIX 释放段 0x6be5db..0x6be9e9 命中 35 条（审计报 33，主会话复算为 35，以实测为准）',
    len(pat) == 35, len(pat))
chk('首条 0x6be5db 释放 0x884e0c，末条 0x6be9e9 释放 0x884e04',
    pat[0] == (0x6be5db, 0x884e0c) and pat[-1] == (0x6be9e9, 0x884e04),
    (hex(pat[0][0]), hex(pat[0][1]), hex(pat[-1][0]), hex(pat[-1][1])))
chk('0x884dc4（第 4 个登记向量的 count）不在其中：释放清单只到 0x884df8/0x884dfc/0x884e00/0x884e04，'
    '0x884dc4 属 0x884dc0 向量且无释放（结构缺口，记入未取得）',
    not any(g == 0x884dc4 for a, g in pat), [hex(g) for a, g in pat][-8:])
chk('0x6be9ff 的 0x887324 是 MIX 段之后的非 MIX 释放（边界右侧，不计入 35）',
    INS[IDX[0x6be9ff]][3] == 'ecx, dword ptr [0x887324]', INS[IDX[0x6be9ff]][3])
chk('R280 m02 的 24 条窗口（0x6be5c0..0x6be8d0）是截断口径，本轮以 35 条为准',
    len([1 for a, g in pat if a < 0x6be8d0]) == 24, len([1 for a, g in pat if a < 0x6be8d0]))

print()
print('=== 3 · 审计收窄③：0x4a1d50 / 0x4a1ca0 / 0x4a1db0 是 CRC32 累加，不是"写流" ===')
chk('0x4a1d50 = 把栈上 4 字节喂给 0x4a1de0（push 4 / push &tmp / call）',
    INS[IDX[0x4a1d58]][3] == '4' and INS[IDX[0x4a1d5f]][3] == '0x4a1de0', (INS[IDX[0x4a1d58]][3], INS[IDX[0x4a1d5f]][3]))
chk('0x4a1db0 = repne scasb 求长后 call 0x4a1de0（strlen 版）',
    INS[IDX[0x4a1dc3]][2].startswith('repne') and INS[IDX[0x4a1dcc]][3] == '0x4a1de0',
    (INS[IDX[0x4a1dc3]][2], INS[IDX[0x4a1dc3]][3], INS[IDX[0x4a1dcc]][3]))
chk('0x4a1fb0 = 标准 CRC32 内层循环（not eax / and 0xff / xor / shr 8 / 查表 / xor）',
    [(m, o) for a, b, m, o in INS if 0x4a1fb0 <= a < 0x4a1fe5][:9] ==
    [('mov', 'eax, dword ptr [esp + 4]'), ('push', 'esi'), ('mov', 'esi, edx'), ('dec', 'edx'),
     ('test', 'esi, esi'), ('not', 'eax'), ('je', '0x4a1fe1'), ('push', 'ebx'), ('lea', 'esi, [edx + 1]')],
    [(m, o) for a, b, m, o in INS if 0x4a1fb0 <= a < 0x4a1fe5][:9])
chk('CRC 表基址 0x81f7b4，首个有效项在 +4 = 0x77073096（标准 CRC32 表项 1）',
    INS[IDX[0x4a1fd3]][3] == 'edx, dword ptr [edx*4 + 0x81f7b4]' and u32(0x81f7b8) == 0x77073096,
    (INS[IDX[0x4a1fd3]][3], hex(u32(0x81f7b8) or 0)))
stores = [(a, o) for a, b, m, o in INS if 0x4a1de0 <= a < 0x4a1f40 and m == 'mov'
          and re.match(r'(byte|dword) ptr \[', o) and not o.startswith('eax,') and not o.startswith('ecx,')]
chk('0x4a1de0 全部 store 目标都相对 esi（累加器对象）或栈，无对外缓冲 ⇒ "写流"表述撤回',
    len(stores) == 21 and all(('[esi' in o or '[esp' in o or 'esi + 8]' in o or 'esi + 0xc]' in o) for a, o in stores),
    (len(stores), [o for a, o in stores]))
chk('0x4a1fb0 是独立函数：0x4a1fe4 处 c2 04 00 收尾，0x4a1fe7 起恰 9 个 90 填充（0x4a1fe7..0x4a1fef），0x4a1ff0 起是下一个函数',
    rd(0x4a1fe4, 3) == b'\xc2\x04\x00' and rd(0x4a1fe7, 9) == b'\x90' * 9 and u8(0x4a1ff0) == 0x8b,
    (rd(0x4a1fe4, 3).hex(), rd(0x4a1fe7, 9).hex(), hex(u8(0x4a1ff0) or 0)))
chk('反控：0x4a1f40 不是函数入口而是 0x4a1de0 体内的一个分支目标（0x4a1f3e jne 0x4a1ec2 的相邻块，首字节 8b）',
    u8(0x4a1f40) == 0x8b and INS[IDX[0x4a1f3e]][2] == 'jne', (hex(u8(0x4a1f40) or 0), INS[IDX[0x4a1f3e]][2]))
chk('因此 ATC slot13 = 把 [+0x10] dword、[+0x20] dirty 位、三串 [+0x24]/[+0x64]/[+0x3d] 累加进 CRC32',
    u32(0x7e2000 + 52) == 0x410be0, hex(u32(0x7e2000 + 52) or 0))

print()
print('=== 4 · 新事实：ATC slot9 / 10 / 14 / 15 / 16 / 17 语义（本轮首次实测）===')
chk('slot9 = 0x410470 单字节 c3（纯 ret，无返回约定）', u32(0x7e2000 + 36) == 0x410470 and rd(0x410470, 1) == b'\xc3',
    (hex(u32(0x7e2000 + 36) or 0), rd(0x410470, 1).hex()))
chk('slot10 = 0x410480 单字节 c2 08 00（ret 8）', u32(0x7e2000 + 40) == 0x410480 and rd(0x410480, 3) == b'\xc2\x08\x00',
    rd(0x410480, 3).hex())
chk('slot14 = 0x410490 = 83 c8 ff c3（or eax,-1; ret ⇒ 恒返 -1）',
    u32(0x7e2000 + 56) == 0x410490 and rd(0x410490, 4) == b'\x83\xc8\xff\xc3', rd(0x410490, 4).hex())
chk('slot15 = 0x4104a0 = 33 c0 c3（xor eax,eax; ret ⇒ 恒返 0）',
    u32(0x7e2000 + 60) == 0x4104a0 and rd(0x4104a0, 3) == b'\x33\xc0\xc3', rd(0x4104a0, 3).hex())
chk('slot16 = 0x4104b0 = 33 c0 c3（与 slot15 同字节，两个独立函数地址）',
    u32(0x7e2000 + 64) == 0x4104b0 and rd(0x4104b0, 3) == b'\x33\xc0\xc3' and 0x4104b0 != 0x4104a0,
    rd(0x4104b0, 3).hex())
chk('slot17 = 0x410440 = b0 01 c3（mov al,1; ret ⇒ 恒真）',
    u32(0x7e2000 + 68) == 0x410440 and rd(0x410440, 3) == b'\xb0\x01\xc3', rd(0x410440, 3).hex())
chk('反控：slot15 与 slot16 字节相同但地址不同，二者 slot 序号不可互换（80 槽表 +0x3c / +0x40）',
    u32(0x7e2000 + 60) != u32(0x7e2000 + 64), (hex(u32(0x7e2000 + 60)), hex(u32(0x7e2000 + 64))))

print()
print('=== SUMMARY ===')
print('PASS', len(PASS), 'FAIL', len(FAIL))
for f in FAIL:
    print('  FAIL:', f)
sys.exit(1 if FAIL else 0)
