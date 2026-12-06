#!/usr/bin/env python3
"""R458 rule-D recomputation plus four-piece wx writes with sha/CR guards."""
import hashlib, os, struct, subprocess, sys, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
b = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase

def off(va):
    return pe.get_offset_from_rva(va - ib)

md = Cs(CS_ARCH_X86, CS_MODE_32)
text = b[0x1000:0x1000 + 0x3e0000]
checks = []

def chk(name, ok, detail=''):
    checks.append((name, bool(ok), detail))

chk('sha', hashlib.sha256(b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
for va, target in [(0x7C9406, 0x7CF7E8), (0x7D0FD8, 0x7CF7E8), (0x7D101C, 0x7CF7E8)]:
    o = off(va)
    rel = struct.unpack_from('<i', b, o + 1)[0]
    chk('e8_' + hex(va), b[o] == 0xe8 and va + 5 + rel == target, (hex(rel), hex(va + 5 + rel)))
for va in [0x7CFB12, 0x7D0B7E]:
    chk('ret_' + hex(va), b[off(va)] == 0xc3)
exact = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for x in d.imports:
        if x.address in (0x7E1278, 0x7E127C, 0x7E12A4):
            exact[x.address] = (d.dll.decode(), x.name.decode() if x.name else hex(x.ordinal))
for va, name in [(0x7E1278, 'HeapAlloc'), (0x7E127C, 'HeapFree'), (0x7E12A4, 'HeapReAlloc')]:
    chk('iat_' + hex(va), exact.get(va) == ('KERNEL32.dll', name), str(exact.get(va)))
chk('stub_not_ff25', b[off(0x410C70):off(0x410C70) + 2] != b'\xff\x25', b[off(0x410C70):off(0x410C70) + 8].hex())
span = [(i.address, i.bytes.hex(), i.mnemonic, i.op_str) for i in md.disasm(b[off(0x410C60):off(0x410C80)], 0x410C60)]
chk('spanning_insn', any(a <= 0x410C70 < a + len(h) // 2 for a, h, _, _ in span), span)
for pat, exp in [(bytes.fromhex('53ff750ce8'), (4, 4)), (bytes.fromhex('505357e8'), (7, 7)),
                 (bytes.fromhex('e8c7e7ffff'), (1, 1)), (bytes.fromhex('83c414'), (600, 600)),
                 (bytes.fromhex('e8dd630000'), (2, 2)), (bytes.fromhex('83c40c'), (2399, 2399)),
                 (bytes.fromhex('deadbeef'), (0, 0))]:
    got = (text.count(pat), b.count(pat))
    chk('cnt_' + pat.hex(), got == exp, got)
for va, h in [(0x7d0fd4, '53ff750ce8'), (0x7d1010, '505357e8'), (0x7d101c, 'e8c7e7ffff'),
              (0x7d1021, '83c414'), (0x7c9406, 'e8dd630000'), (0x7c9412, '83c40c')]:
    got = b[off(va):off(va) + len(h) // 2].hex()
    chk('bytes_' + hex(va), got == h, got)
r1 = [i.address for i in md.disasm(b[off(0x7cf7e8):off(0x7cfb13)], 0x7cf7e8) if i.mnemonic == 'ret']
r2 = [i.address for i in md.disasm(b[off(0x7d0a20):off(0x7d0b7f)], 0x7d0a20) if i.mnemonic == 'ret']
chk('callee_unique_ret', r1 == [0x7cfb12], r1)
chk('helper_unique_ret', r2 == [0x7d0b7e], r2)
chk('neg_bad_sha', hashlib.sha256(b).hexdigest() != '0' * 64)
chk('neg_bad_e8', not (b[off(0x7D101C)] == 0xe8 and struct.unpack_from('<i', b, off(0x7D101C) + 1)[0] == 0))
chk('neg_bad_iat', exact.get(0x7E1278) != ('KERNEL32.dll', 'VirtualAlloc'))
nfail = sum(1 for _, ok, _ in checks if not ok)
with open('_r458/main_recompute.txt', 'w') as f:
    for name, ok, detail in checks:
        f.write(('PASS' if ok else 'FAIL') + ' ' + name + (' ' + str(detail) if not ok else '') + '\n')
    f.write('TOTAL %d PASS %d FAIL %d\n' % (len(checks), len(checks) - nfail, nfail))
if nfail:
    print('RECOMPUTE FAIL', nfail)
    sys.exit(1)
print('RECOMPUTE PASS', len(checks), '/', len(checks))

# board archiving: move first two sections (R406/R407) into the archive.
board = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
archive = 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
bb = open(board, 'rb').read()
ab = open(archive, 'rb').read()
assert bb.count(b'\r') == 0 and len(bb.splitlines()) == 255
assert ab.count(b'\r') == 2952
text_board = bb.decode('utf-8')
lines = text_board.splitlines(keepends=True)
end = next(i for i, l in enumerate(lines) if l.startswith('## R408'))
prefix = ''.join(lines[:end])
rest = ''.join(lines[end:])
assert prefix.startswith('## R406') and 'R407' in prefix and 'R408' not in prefix

def wx_write(path, data, old_sha, cr_expect):
    cur = open(path, 'rb').read()
    assert hashlib.sha256(cur).hexdigest() == old_sha, (path, 'sha mismatch')
    assert cur.count(b'\r') == cr_expect, (path, 'cr mismatch')
    with open(path, 'wb') as f:
        f.write(data)
    got = open(path, 'rb').read()
    assert got == data and got.count(b'\r') == cr_expect

bakdir = 'R17_LEAD_BASELINE'
stamp = time.strftime('%Y%m%dT%H%M%S')

def backup(tag, path):
    p = os.path.join(bakdir, path.replace('/', '_') + '.R458_' + tag + '_' + stamp + '.wx.bak')
    with open(p, 'xb') as f:
        f.write(open(path, 'rb').read())
    return p

backup('ARCHIVE_PRE', archive)
backup('BOARD_PRE', board)
new_archive = ab + prefix.encode('utf-8')
wx_write(archive, new_archive, hashlib.sha256(ab).hexdigest(), 2952)

add_common = ('\n## 2.746（2026-12-06）0x7CF7E8 三调用点 cdecl 栈清账与 IAT 条件纠偏\n'
              '- 2516/2517 HY4-free 执行卡（请80/实9/19轮）与 2518 HY4-free 审计（请65/实9轮）全回收无OVERTIME；主会话规则D复算 29/29 PASS。\n'
              '- 三处 E8→0x7CF7E8：0x7C9406 rel32 +25565、0x7D0FD8 -6133、0x7D101C -6201；0x7CF7E8 ret C3@0x7CFB12、0x7D0A20 ret C3@0x7D0B7E，唯一 ret，自清0。\n'
              '- 0x7D101C 后 add esp,0x14 回收 5 dword：3 个给 0x7D0A20（eax/ebx/edi@0x7D1010-1012）+2 个给 0x7CF7E8（ebx/[ebp+0xC]@0x7D1018-1019）；0x7C9406 后 add esp,0xC 回收 3 dword（esi/eax/push9）。\n'
              '- 审计复算确认 IAT 0x7E1278=KERNEL32.dll!HeapAlloc、0x7E127C=HeapFree、0x7E12A4=HeapReAlloc；卡A审计所谓导入表不存在被否证。栈基线相等仍依赖 0x7D0FFA 调用约定，静态仅证 ret C3 两 callee。\n')
add_led = ('\n## §1793（2026-12-06）R458 调用约定 cdecl 与 IAT 身份纠偏\n'
           '- 0x7D101C 清栈差额 0x14 由前序三参 helper 加本调用两参组成；callee 0x7CF7E8/0x7D0A20 都 ret C3，caller 侧 cdecl 清栈 H1 成立。\n'
           '- 主会话 29/29 复算含 E8 rel32、唯一 ret、IAT 名、锚点计数、错锚及三项反控；审计错误结论已复算否证。\n')
add_lock = ('\n## ACU · R17 第 458 轮（2026-12-06）· cdecl 五 dword 清栈账本闭合与 IAT 纠偏\n'
            '- 任务2516/2517（HY4-free 请80/实9、19轮）交付 _r458/cardA_evidence.txt+cardA_summary.md 与 cardB_evidence.txt+cardB_summary.md，均判 H1；任务2518（HY4-free 请65/实9轮）交付 audit_recheck.md，H1 未被反证但纠正 A/B 栈基线条件式表述。\n'
            '- 主会话规则D复算 29/29 PASS：3处E8 rel32、两处唯一ret C3、IAT 0x7E1278/0x7E127C/0x7E12A4 导入名、锚点命中（53ff750ce8=4/4、505357e8=7/7、e8c7e7ffff=1/1、83c414=600/600、e8dd630000=2/2、83c40c=2399/2399、deadbeef=0/0）、0x7D0FD5 错锚纠为0x7D0FD4、三项反控。\n'
            '- 四件套 wx 备份+旧 sha/CR 断言写入；看板先归档 R406/R407 两段；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py，未启动 gamemd.exe，未整段 detail，无孤儿进程。\n')
add_board = ('\n## R458（2026-12-06）0x7CF7E8 调用约定 H1 与 IAT 纠偏\n'
             '- 2516/2517 HY4-free 80轮卡（实9/19轮）交付栈账本与三调用点证据，2518 HY4-free 65轮审计（实9轮）交付审计；三卡无OVERTIME。\n'
             '- 主会话复算29/29 PASS；0x7D101C add esp,0x14=3+2 dword cdecl 清栈，callee ret C3；IAT 0x7E1278=HeapAlloc 由导入表实钉，审计反证被否。\n'
             '- 看板先归档R406/R407两段；四项CR OK；未改EXE/FACT_INDEX/DISC_RECHECK/check_disc.py、未启动gamemd.exe、未整段detail、无孤儿。\n')

for path, add, cr in [
    ('lead/next_re_20261117_r14/R14_COMMON.md', add_common, 1081),
    ('lead/GOAL_THREE_TARGETS_20261018.md', add_led, 337),
    ('lead/LEAD_LOCK', add_lock, 137),
]:
    old = open(path, 'rb').read()
    backup('FOURPIECE_PRE', path)
    data = old + add.encode('utf-8')
    wx_write(path, data, hashlib.sha256(old).hexdigest(), cr)

new_board = rest + add_board
assert new_board.count('\r') == 0
backup('BOARD_APPEND_PRE', board)
wx_write(board, new_board.encode('utf-8'), hashlib.sha256(bb).hexdigest(), 0)
assert len(new_board.splitlines()) <= 300, len(new_board.splitlines())
print('BOARD lines', len(new_board.splitlines()), 'ARCHIVE lines', len(new_archive.splitlines()))
