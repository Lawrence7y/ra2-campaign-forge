"""R238 step 2: append the four sections + subagent terminal-state paragraph.
wx backup -> assert old sha & CR -> one-shot write -> read-back."""
import hashlib, os, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
SUB14 = """**子代理终态（如实记录）.** R238-E1（hy4 / `e1/`）**succeeded**，落盘 `e1.py` + `RAW.txt` + `REPORT.md`，自带 15 PASS / 0 FAIL；R238-E2（hy4 / `e2/`）**succeeded**，落盘 `e2.py` + `report` 9/9 PASS；跨家族审计 R238-AUDIT（deepseek 只读 / `audit/`）**succeeded**，落盘 `audit.py` + `VERDICT.md`（A1~A14 = TRUE 12 / PARTIAL 2 / FALSE 0）。两 PARTIAL 由主会话 `m21` 复算后采纳，审计的「候选 2..7 = 22」被 `m21` P4 驳回（实测 98）。三张卡均一次到位、无 [OVERTIME] 记录。

"""
SUBGOAL = """**子代理终态.** E1（15/15）与 E2（9/9）均 succeeded；deepseek 只读审计 succeeded（VERDICT 6061 B，TRUE 12 / PARTIAL 2 / FALSE 0），两 PARTIAL 经 `m21` 复算采纳、1 条附加事实经 `m21` P4 驳回。无 OVERTIME。

"""
SUBLOCK = """**子代理终态.** #R238-E1 succeeded（`e1/`，15 PASS / 0 FAIL）；#R238-E2 succeeded（`e2/`，9/9 PASS）；#R238-AUDIT（deepseek 只读）succeeded（`audit/VERDICT.md`，TRUE 12 / PARTIAL 2 / FALSE 0）。均无 [OVERTIME]；两 PARTIAL 经 `m21` 复算采纳，1 条附加事实被驳回。

"""
SUBBOARD = """**子代理终态.** E1（15/15）、E2（9/9）、deepseek 只读审计（TRUE 12 / PARTIAL 2 / FALSE 0）三张卡全部 succeeded，无 OVERTIME；两 PARTIAL 经 `m21` 复算采纳，审计「候选 2..7 = 22」经 `m21` P4 驳回（实测 98）。

"""
PLAN = [
    (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081, 'sec_r14.md', SUB14),
    (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337, 'goal_sec.md', SUBGOAL),
    (BASE + '/lead/LEAD_LOCK', 137, 'lock_sec.md', SUBLOCK),
    (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0, 'board_sec.md', SUBBOARD),
]
for path, cr, secfile, sub in PLAN:
    old = open(path, 'rb').read()
    assert old.count(b'\r') == cr, '%s CR %d != %d' % (path, old.count(b'\r'), cr)
    sec = open(BASE + '/_r238_r17/' + secfile, 'rb').read()
    assert sec.count(b'\r') == 0
    add = sec + (b'\n' if not sec.endswith(b'\n') else b'') + sub.encode()
    new = old + add
    assert new.count(b'\r') == cr, '%s new CR %d' % (path, new.count(b'\r'))
    if path.endswith('STATUS_BOARD.md'):
        assert new.count(b'\n') <= 300, 'board %d lines' % new.count(b'\n')
    dst = '%s/%s.before_r238_append_%s.bak' % (BKD, os.path.basename(path), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(path, 'rb').read()) == sha(old), 'concurrent change ' + path
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new, 'read-back mismatch ' + path
    print('OK %-24s cr=%d lines=%d bytes=%d sha=%s' % (os.path.basename(path), back.count(b'\r'), back.count(b'\n'), len(back), sha(back)[:16]))
