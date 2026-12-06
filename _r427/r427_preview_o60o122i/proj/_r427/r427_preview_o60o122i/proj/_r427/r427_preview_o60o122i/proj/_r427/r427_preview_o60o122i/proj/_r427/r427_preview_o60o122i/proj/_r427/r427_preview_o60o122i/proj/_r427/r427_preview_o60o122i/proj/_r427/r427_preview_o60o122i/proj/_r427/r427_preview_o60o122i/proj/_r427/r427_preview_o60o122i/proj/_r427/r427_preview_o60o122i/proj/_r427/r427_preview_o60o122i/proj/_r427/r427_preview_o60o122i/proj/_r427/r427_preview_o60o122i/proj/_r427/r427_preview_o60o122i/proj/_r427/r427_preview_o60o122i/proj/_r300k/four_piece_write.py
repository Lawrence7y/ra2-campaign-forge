#!/usr/bin/env python3
"""R300K board archive and four-piece append with wx backups and assertions."""
import hashlib
import secrets
import time
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
CARD = ROOT / 'lead/next_re_20261117_r14'
LOCK = ROOT / 'lead/LEAD_LOCK'
BAK = ROOT / 'R17_LEAD_BASELINE'
BAK.mkdir(exist_ok=True)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def backup(path, old, tag):
    stamp = time.strftime('%Y%m%dT%H%M%S')
    tok = secrets.token_hex(4)
    bak = BAK / f'{path.name}.R300K.{tag}.{stamp}.{tok}.wx.bak'
    with bak.open('xb') as f:
        f.write(old)
    assert sha(bak.read_bytes()) == sha(old), ('backup sha', path)
    return bak


def append(path, text, expect_cr, expect_lf=None, tag='x'):
    old = path.read_bytes()
    assert old.count(b'\r') == expect_cr, ('old CR', path, old.count(b'\r'), expect_cr)
    old_sha = sha(old)
    if expect_lf is not None:
        assert old.count(b'\n') == expect_lf, ('old LF', path, old.count(b'\n'), expect_lf)
    bak = backup(path, old, tag)
    new = old + text.encode('utf-8')
    assert new.count(b'\r') == expect_cr, ('new CR', path, new.count(b'\r'), expect_cr)
    with path.open('wb') as f:
        f.write(new)
    back = path.read_bytes()
    assert back == new and sha(back) == sha(new), ('readback', path)
    assert back.count(b'\r') == expect_cr and back[:len(old)] == old, ('post', path)
    return str(bak), old_sha, sha(back), len(back.splitlines())


def archive_first_two_sections():
    board = CARD / 'STATUS_BOARD.md'
    archive = CARD / 'BOARD_ARCHIVE.md'
    old_board = board.read_bytes()
    old_archive = archive.read_bytes()
    assert old_board.count(b'\r') == 0
    assert old_archive.count(b'\r') == 2952
    assert old_board.count(b'\n') == 261
    lines = old_board.decode('utf-8').splitlines(keepends=True)
    heads = [i for i, line in enumerate(lines) if line.startswith('## ')]
    assert len(heads) >= 3, ('board sections', len(heads))
    cut = heads[2]
    moved = ''.join(lines[:cut]).encode('utf-8')
    remain = ''.join(lines[cut:]).encode('utf-8')
    bak_board = backup(board, old_board, 'board-archive')
    bak_archive = backup(archive, old_archive, 'archive-board')
    new_archive = old_archive + moved
    assert new_archive.count(b'\r') == 2952
    with archive.open('wb') as f:
        f.write(new_archive)
    assert archive.read_bytes() == new_archive
    with board.open('wb') as f:
        f.write(remain)
    assert board.read_bytes() == remain and board.read_bytes().count(b'\r') == 0
    return str(bak_board), str(bak_archive), len(remain.splitlines()), len(new_archive.splitlines())


r14 = '''

## 2.543 R300K static: callback-slot setter and dispatcher call protocol
- Q1 the 0x7d06be body is a callback-slot installer, not a flag helper. Its 13-row ret-bounded body pushes 9 twice around calls to 0x7cd9f5 and 0x7cda56, loads the original caller argument from [esp+0xc] after two pushes, saves the old 0xb782c8 value in esi, writes the argument into 0xb782c8 at 0x7d06d2, calls the unlock helper and returns the old value in eax. The slot array 0x87c2a8 has four exact operand references and 0x7cda56 pushes dword ptr [eax*4+0x87c2a8]; PE imports resolve IAT slots 0x7e11f4, 0x7e11e8 and 0x7e11ec to InitializeCriticalSection, EnterCriticalSection and LeaveCriticalSection. Verdict H2; no runtime callback identity or pointer value is claimed.
- Q2 the three direct callers of dispatcher 0x7d06e8 do not share one argument-shape protocol. Raw-rel32 E8 in-edges are exactly three at 0x7c9461, 0x7d1063 and 0x7d33df; nearest register push pairs are two [esp+4] reads in the first site and a single esi push in each of the other two. The 0x7c8e17 thunk remains a six-row 14-byte pure forwarder with 2832 direct callers, zero post-call eax use in its own body and zero memory stores. Verdict H2.
- Free executors 1794 10 harness turns and 1795 36 harness turns, no overtime notes; auditor 1796 reported ACTUAL_TURNS=10 and its wait command exceeded 600 seconds in the foreground. Lead rule-D recompute 65 of 65 PASS; auditor script-defect recompute 5 of 5 PASS after four audit FAIL lines were traced to auditor-side key and pattern errors. Evidence _r300k/EVIDENCE_R300K.md.
'''

ledger = '''

## §1593 R300K static: callback-slot installer and dispatcher protocol
- The 0x7d06be setter is a critical-section-protected installer for global 0xb782c8. It saves the old global in esi, writes the original [esp+4] argument into the global at 0x7d06d2, uses fixed index 9 through slot array 0x87c2a8, calls 0x7cd9f5 and 0x7cda56, and returns the old global. The three IAT slots resolve to KERNEL32 InitializeCriticalSection, EnterCriticalSection and LeaveCriticalSection. Verdict H2, with no runtime identity assertion.
- The three dispatcher call sites have distinct register-push shapes and the 0x7c8e17 thunk does not consume the returned pointer in its own strict body, so the single-registration-protocol and second-consumer hypotheses are refuted. Exact raw E8 in-edges are 3 to 0x7d06e8, 2 to 0x7c9442 and 2832 to 0x7c8e17, with all fake targets zero.
- Free executors 1794 10 turns and 1795 36 turns, auditor 1796 10 turns with a 600-second foreground wait timeout; lead rule-D recompute 65 of 65 PASS and audit-defect recompute 5 of 5 PASS. Evidence _r300k/EVIDENCE_R300K.md.
'''

lock = '''
AU-297 · R300K 静态本体收口. 0x7d06be 严格体 13 行，两次压入索引 9 并经 0x7cd9f5 与 0x7cda56 保护，mov eax,[esp+0xc] 在两次 push 后仍取原 [esp+4] 参数，旧 0xb782c8 存入 esi，0x7d06d2 写入新值，末尾 mov eax,esi 返回旧值。0x87c2a8 精确引用四处，0x7cda56 用 eax*4+0x87c2a8 压入；IAT 0x7e11f4/0x7e11e8/0x7e11ec 分别为 KERNEL32 InitializeCriticalSection、EnterCriticalSection、LeaveCriticalSection，判 H2 回调槽安装器而非标志。三个 0x7d06e8 调用点最近压栈形状分别为两条 [esp+4]、单条 esi、单条 esi；0x7c8e17 为 6 行 14 字节纯转发且 2832 直接调用者，严格体零 eax 使用与零存储，判 H2。免费执行 #1794 10 轮、#1795 36 轮无 OVERTIME，审计 #1796 10 轮且 wait 前台 600 秒超时；主会规则 D 65/65 PASS、审计缺陷复算 5/5 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r300k/EVIDENCE_R300K.md。
'''

board = '''
## R300K · 静态本体：回调槽安装器与分发调用协议
- 两问：0x7d06be 是否为受临界区保护的 0xb782c8 回调槽安装器；三个 0x7d06e8 调用点是否共享注册协议且 0x7c8e17 是否保存返回指针。判词 H2/H2。
- 安装器两次压入索引 9，0x87c2a8 四处精确引用，三个 IAT 解析为 KERNEL32 临界区函数；旧值入 esi、新值写 0xb782c8、旧值返回。三调用点压栈形状分别为两条 [esp+4]、单条 esi、单条 esi；转发桩严格体零返回指针消费。
- 免费 #1794 10 轮、#1795 36 轮无 OVERTIME，审计 #1796 10 轮且 wait 600 秒前台超时；主会 65/65 PASS、审计缺陷复算 5/5 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300k/EVIDENCE_R300K.md。
'''

arch_bak, arc_bak, remain_lines, arch_lines = archive_first_two_sections()
results = [
    append(CARD / 'R14_COMMON.md', r14, 1081, 21224, 'r14'),
    append(ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', ledger, 337, 52988, 'ledger'),
    append(LOCK, lock, 137, 12890, 'lock'),
    append(CARD / 'STATUS_BOARD.md', board, 0, None, 'board'),
]
print('archive board backup=%s archive backup=%s board_lines_after_archive=%d archive_lines=%d' % (arch_bak, arc_bak, remain_lines, arch_lines))
for result in results:
    path, bak, old_sha, new_sha, lines = result
    print('%s: backup=%s old=%s new=%s lines=%d' % (path, bak, old_sha[:16], new_sha[:16], lines))
