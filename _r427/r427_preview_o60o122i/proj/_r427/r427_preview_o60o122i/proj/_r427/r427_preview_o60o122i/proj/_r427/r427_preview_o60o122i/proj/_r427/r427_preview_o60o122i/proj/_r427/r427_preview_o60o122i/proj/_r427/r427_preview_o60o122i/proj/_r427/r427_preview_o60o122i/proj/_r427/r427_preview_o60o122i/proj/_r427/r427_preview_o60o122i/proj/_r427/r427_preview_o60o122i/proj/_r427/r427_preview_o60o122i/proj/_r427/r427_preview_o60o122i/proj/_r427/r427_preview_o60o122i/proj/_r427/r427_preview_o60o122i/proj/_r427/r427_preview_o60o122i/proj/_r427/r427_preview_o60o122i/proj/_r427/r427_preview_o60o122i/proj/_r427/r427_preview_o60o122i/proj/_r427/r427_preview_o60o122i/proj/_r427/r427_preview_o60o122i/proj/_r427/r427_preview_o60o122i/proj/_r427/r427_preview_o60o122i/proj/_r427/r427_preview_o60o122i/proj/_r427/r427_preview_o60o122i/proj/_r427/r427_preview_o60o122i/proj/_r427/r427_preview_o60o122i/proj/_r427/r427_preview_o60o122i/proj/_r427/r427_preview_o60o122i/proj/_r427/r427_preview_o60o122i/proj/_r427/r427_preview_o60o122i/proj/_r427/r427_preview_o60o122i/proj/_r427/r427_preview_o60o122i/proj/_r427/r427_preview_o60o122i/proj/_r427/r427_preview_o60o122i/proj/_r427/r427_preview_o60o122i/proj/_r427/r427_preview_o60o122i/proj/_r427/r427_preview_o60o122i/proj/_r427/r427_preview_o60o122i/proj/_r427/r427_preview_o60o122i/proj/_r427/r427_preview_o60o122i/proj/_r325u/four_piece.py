#!/usr/bin/env python3
# R325U four-piece append with wx backup, sha/CR assert, one-shot write and readback.
import os, hashlib, time

BASE = '/home/t628/projects/ra2-campaign-forge'
LEAD = os.path.join(BASE, 'lead')
R14 = os.path.join(LEAD, 'next_re_20261117_r14', 'R14_COMMON.md')
BOARD = os.path.join(LEAD, 'next_re_20261117_r14', 'STATUS_BOARD.md')
ARCH = os.path.join(LEAD, 'next_re_20261117_r14', 'BOARD_ARCHIVE.md')
LEDGER = os.path.join(LEAD, 'GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(LEAD, 'LEAD_LOCK')
BK = os.path.join(BASE, 'R17_LEAD_BASELINE')
os.makedirs(BK, exist_ok=True)
STAMP = 'r325u_%d' % int(time.time())

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read(p):
    with open(p, 'rb') as f:
        return f.read()

def backup(p):
    b = read(p)
    name = os.path.basename(p) + '.' + STAMP + '.bak'
    path = os.path.join(BK, name)
    with open(path, 'xb') as f:
        f.write(b)
    return path, b

def commit(p, old, new, expect_cr, expect_sha):
    assert sha(old) == expect_sha, (p, 'old sha mismatch')
    assert old.count(b'\r') == expect_cr, (p, 'old CR mismatch')
    # One-shot write via temporary file and atomic replace.
    tmp = p + '.r325u.tmp'
    with open(tmp, 'wb') as f:
        f.write(new)
    os.replace(tmp, p)
    rb = read(p)
    assert rb == new, (p, 'readback mismatch')
    print('COMMIT', p, 'old_cr', expect_cr, 'new_cr', rb.count(b'\r'),
          'old_sha', sha(old)[:16], 'new_sha', sha(rb)[:16])

# ---- Board archive: board 261 lines >= 260, archive first two segments. ----
bpath, board_old = backup(BOARD)
apath, arch_old = backup(ARCH)
assert board_old.count(b'\r') == 0
assert arch_old.count(b'\r') == 2952
text = board_old.decode('utf-8')
lines = text.split('\n')
# Find segment boundaries (lines beginning with ## ).
idx = [i for i, ln in enumerate(lines) if ln.startswith('## ')]
assert len(idx) >= 4, ('board segments', len(idx))
cut = idx[2]  # first two segments are lines [0, cut)
archived = '\n'.join(lines[:cut])
remaining = '\n'.join(lines[cut:])
# Board archived block ends at cut-1; keep one newline separation in archive.
arch_new = arch_old + (archived.rstrip('\n') + '\n').encode('utf-8')
board_mid = remaining.encode('utf-8')
assert arch_new.count(b'\r') == 2952
assert board_mid.count(b'\r') == 0
# Board new line count before append: count of remaining lines.
print('ARCHIVE first_two_segments cut_line', cut, 'archived_lines', cut,
      'board_remaining_lines', board_mid.count(b'\n') + (1 if board_mid and not board_mid.endswith(b'\n') else 0))
commit(ARCH, arch_old, arch_new, 2952, sha(arch_old))
commit(BOARD, board_old, board_mid, 0, sha(board_old))

# ---- Prepare append blocks ----
r14_block = '''## 2.594
R325U static main attack. Question A: for seven zero-taken target-return paths in the 0x7c91d0 window, one path 0x7c9232 to 0x7c9258 has a concrete cmp/test predicate test edi,3 at 0x7c923c feeding jne 0x7c9242, dec ecx at 0x7c9235 feeding je 0x7c92c6, and shr ecx,2 at 0x7c9246 feeding jne 0x7c92b7; paths 3 and 7 are structurally forced. Question B: six of eight zero-indirect vtables have exact-token hits outside 0x5c0000 through 0x5c2000, with 160 genuine static mov stores writing the vtable address. Free executors 1986 9 turns 2.22 min no overtime and 1987 15 turns 10.95 min OVERTIME, both 80 requested. Lead rule-D Capstone recomputation matched 112/12/19/1/2 and all per-vtable token totals. No FACT_INDEX or gate edit. Evidence _r325u/EVIDENCE_R325U.md.
'''

ledger_block = '''## §1641
R325U static main attack. In the 0x7c91d0 window the seven zero-taken target-return paths are not all pure structural fall-through: path 0x7c9232 to 0x7c9258 has test edi,3, dec ecx and shr ecx,2 feeding distinct conditional jumps, while paths 3 and 7 have no outgoing edge leaving the printed chain. For the eight zero-indirect vtables with LE32 stores in 0x5c0000 through 0x5c2000, six have exact operand-token hits outside the range and all 160 outside hits classify as genuine static mov stores writing the vtable address as final immediate source; encoded E8 or E9 in-edges remain zero. Free executors 1986 9 turns and 1987 15 turns with OVERTIME, both 80 requested; lead rule-D recomputation consistent. No FACT_INDEX or gate edit; F23 and F35 stay unraised because coverage.tsv and function_atlas.tsv remain absent, and the 86.19 historical value is unchanged. Evidence _r325u/EVIDENCE_R325U.md.
'''

lock_block = '''
KKKK - R325U static closure. Q1 H1: among seven zero-taken target-return paths in the 0x7c91d0 window, path 0x7c9232 to 0x7c9258 has test edi,3 at 0x7c923c feeding jne 0x7c9242, dec ecx at 0x7c9235 feeding je 0x7c92c6, and shr ecx,2 at 0x7c9246 feeding jne 0x7c92b7; paths 3 and 7 are structurally forced. Q2 H1: six of eight zero-indirect vtables have exact operand-token hits outside 0x5c0000 through 0x5c2000, with 160 genuine static mov stores; all eight still have zero encoded E8 or E9 in-edges. Free executors 1986 9 turns 2.22 min no overtime and 1987 15 turns 10.95 min OVERTIME, both 80 requested; lead rule-D Capstone recomputation matched 112/12/19/1/2 and all per-vtable token totals. Evidence _r325u/EVIDENCE_R325U.md.
'''

board_block = '''## 第 323 轮 R325U 静态本体收口
- 两问：0x7c91d0 窗口七条零 taken 条件边路径能否绑定到具体 cmp/test 谓词；八个零间接虚表在 0x5c0000 至 0x5c2000 之外是否有静态写入锚点。判词 H1/H1。
- 卡 A：窗口 112 行；七路径跳数 17/11/8/11/10/6/4 全匹配，jcc 总 12、flag 总 19；路径 0x7c9232 至 0x7c9258 有 test edi,3 于 0x7c923c 喂 jne 0x7c9242、dec ecx 于 0x7c9235 喂 je 0x7c92c6、shr ecx,2 于 0x7c9246 喂 jne 0x7c92b7；路径 3 和 7 无出边离开打印链。
- 卡 B：八个虚表精确命中 54/45/26/32/3/2/3/7，区间外 53/44/24/31/0/0/2/6；合计 172 命中、160 区间外命中且全部为真实 mov 立即数写入；编码 E8/E9 入边均为零，伪址 0x7eafd 零命中。
- 免费执行 #1986 9 轮 2.22 分无 OVERTIME、#1987 15 轮 10.95 分有 OVERTIME（预算 8 分），均申请 80 轮；主会话 Capstone 独立复算 112/12/19/1/2 及各虚表命中数一致。
- 已先归档最早两段至 BOARD_ARCHIVE；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r325u/EVIDENCE_R325U.md。
'''

# ---- Commit four pieces with fresh pre-assert per file ----
for p, block, expect_cr in [
    (R14, r14_block, 1081),
    (LEDGER, ledger_block, 337),
    (LOCK, lock_block, 137),
    (BOARD, board_block, 0),
]:
    bpath, old = backup(p)
    assert old.count(b'\r') == expect_cr, (p, 'CR drift')
    new = old + block.encode('utf-8')
    if p == BOARD:
        nl = new.count(b'\n') + (1 if not new.endswith(b'\n') else 0)
        assert nl <= 300, ('board lines', nl)
        print('BOARD_LINES', nl)
    commit(p, old, new, expect_cr, sha(old))

# ---- Final invariant and hygiene verification ----
files = [(R14, 1081), (LEDGER, 337), (LOCK, 137), (BOARD, 0), (ARCH, 2952)]
for p, cr in files:
    b = read(p)
    print('FINAL', os.path.basename(p), 'CR', b.count(b'\r'), 'expect', cr,
          'LF', b.count(b'\n'), 'sha', sha(b)[:16])
    assert b.count(b'\r') == cr
print('FOUR_PIECE_OK')
