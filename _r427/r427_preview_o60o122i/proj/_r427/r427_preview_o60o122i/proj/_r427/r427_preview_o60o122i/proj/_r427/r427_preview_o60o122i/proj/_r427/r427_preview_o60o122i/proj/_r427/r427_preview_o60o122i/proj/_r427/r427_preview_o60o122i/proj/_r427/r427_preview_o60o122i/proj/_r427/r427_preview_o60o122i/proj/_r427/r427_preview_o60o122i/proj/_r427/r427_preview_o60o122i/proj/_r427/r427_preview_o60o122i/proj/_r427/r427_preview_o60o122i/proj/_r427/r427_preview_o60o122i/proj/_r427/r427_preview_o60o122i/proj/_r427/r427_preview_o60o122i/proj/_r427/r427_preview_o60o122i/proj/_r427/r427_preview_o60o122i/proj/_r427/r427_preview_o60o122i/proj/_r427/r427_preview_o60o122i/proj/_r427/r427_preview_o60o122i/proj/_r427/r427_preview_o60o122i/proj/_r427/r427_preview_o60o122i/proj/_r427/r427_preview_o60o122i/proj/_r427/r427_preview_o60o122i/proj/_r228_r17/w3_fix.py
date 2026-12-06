"""R228 w3: exact-string corrections after wait_subagents returned final numbers.

Replaces the interim audit assertion count (122) with the final one (136) and adds
the measured turn/time facts. Write discipline: wx backup -> assert old sha+CR ->
single write -> read back and re-assert CR and payload delta.
"""
import hashlib
import os
import time

BASE = '/home/t628/projects/ra2-campaign-forge'
D = BASE + '/lead/next_re_20261117_r14'
BASELINE = D + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')


def sha(b):
    return hashlib.sha256(b).hexdigest()


REPL = [
    # 1) audit assertion count 122 -> 136, plus measured turns/time
    ('**122 断言 0 FAIL**，13 条判定 = **TRUE 11 / PARTIAL 2 / FALSE 0**，17 条负控全 PASS',
     '**136 断言 0 FAIL**（49 回合 / 8.45 分 / 有 OVERTIME 标记），13 条判定 = **TRUE 11 / PARTIAL 2 / FALSE 0**，17 条负控全 PASS'),
    ('122 断言 0 FAIL，TRUE 11 / PARTIAL 2 / FALSE 0',
     '136 断言 0 FAIL（49 回合 / 8.45 分），TRUE 11 / PARTIAL 2 / FALSE 0'),
    ('122 断言 0 FAIL，TRUE 11 / PARTIAL 2 / FALSE 0，17 负控全 PASS',
     '136 断言 0 FAIL（49 回合 / 8.45 分），TRUE 11 / PARTIAL 2 / FALSE 0，17 负控全 PASS'),
    # 2) executor turns
    ('**35/0 PASS**，其「0x7d7491 是 GetLocaleInfoA 回退」',
     '**35/0 PASS**（35 回合 / 10.68 分），其「0x7d7491 是 GetLocaleInfoA 回退」'),
    ('**63/0 PASS**，其 F3 重新定性',
     '**63/0 PASS**（26 回合 / 3.95 分），其 F3 重新定性'),
]


def patch(path, name, exp_cr, pairs):
    old = open(path, 'rb').read()
    old_sha = sha(old)
    assert old.count(b'\r') == exp_cr, '%s CR %d != %d' % (name, old.count(b'\r'), exp_cr)
    text = old.decode('utf-8')
    hits = 0
    for src, dst in pairs:
        n = text.count(src)
        if n:
            hits += n
            text = text.replace(src, dst)
    assert hits > 0, 'no replacement matched in ' + name
    new = text.encode('utf-8')
    assert b'\r' not in new or exp_cr > 0
    bak = os.path.join(BASELINE, '%s.before_r228_fix_%s.bak' % (name, STAMP))
    fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, old)
    finally:
        os.close(fd)
    assert sha(open(bak, 'rb').read()) == old_sha, 'backup mismatch ' + name
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert sha(back) == sha(new), 'verify failed ' + name
    assert back.count(b'\r') == exp_cr, 'CR drifted ' + name
    print('%-14s %d -> %d B  CR=%d  replacements=%d  backup=%s'
          % (name, len(old), len(back), back.count(b'\r'), hits, os.path.basename(bak)))


if __name__ == '__main__':
    patch(D + '/R14_COMMON.md', 'R14_COMMON', 1081, REPL)
    patch(BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 'GOAL_THREE', 337, REPL)
    patch(BASE + '/lead/LEAD_LOCK', 'LEAD_LOCK', 137, REPL)
    patch(D + '/STATUS_BOARD.md', 'STATUS_BOARD', 0, REPL)
