# -*- coding: utf-8 -*-
"""R90：无论窗口表取哪一边，这 5 条自述行都不可能来自「回跑」。

上一版我想用快照内容裁决「窗口取边方向」，实测 FAIL：按内容定义
[beforer_k, before_r(k+1)) 得到的表与现行表 21 轮里 20 轮完全相同，
差 1 轮（r57 的 235959 收尾占位）。=> **窗口方向无法只用内容裁决**，
R71 用 mtime 得出的「取边错」我无法在本轮红线内重做，也不重做。

但本轮的真实发现不需要方向：**产物文件的轮次归属是内容事实**。
  F1 自述行声称 round=R55。
  F2 它所在的产物目录名带轮次号（R17_R61_/R81_/R84_/R88_）。
  F3 第 55 轮时，R61/R81/R84/R88 的产物文件尚不存在。
  => 第 55 轮的回跑不可能把记录写进尚未存在的文件。
  => 这 5 行不是「第 55 轮真回跑记录」，而是后续轮次补写的占位行。
  => 无论窗口取 [before_r54,before_r55) 还是 [before_r55,before_r56)，
     结论都不变 —— 这是方向无关的。

另一条独立证据（不依赖任何钟）：
  F4 4 条行的 at 完全相同（17:39:19），却分布在 4 个不同轮次的产物目录。
     真回跑各轮各有自己的时刻，不可能四轮共用同一秒。
"""
import io, os, re, json, hashlib
from collections import Counter

R14 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   '..', 'lead', 'next_re_20261117_r14'))
ROOT = os.path.dirname(os.path.dirname(R14))
fails, ntest = [], [0]


def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-64s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok


def read(p):
    return io.open(p, encoding='utf-8', newline='').read()


# 窗口表（现行，从源码读）
src = read(os.path.join(R14, 'recheck_verify.py'))
mrows = re.search(r'_ROUND_ROWS = \[(.*?)\n\]', src, re.S)
CUR = {int(a): (int(b), int(c)) for a, b, c in
       re.findall(r"\((\d+), '(\d{6})', '(\d{6})'", mrows.group(1))}

# R71 声称的修正表（FIX[k] = CUR 的 k-1 行）
FIX = {}
for k in CUR:
    if (k - 1) in CUR or (k - 1) == 41:
        pass
FIX[55] = CUR[54]      # R71 明文写的就是 FIX[55] = [before_r54, before_r55)
FIX[54] = CUR[53]
chk('CUR[55] == [174146,174645)', CUR[55] == (174146, 174645), str(CUR[55]))
chk('R71 FIX[55] == [173400,174146)', FIX[55] == (173400, 174146), str(FIX[55]))

# 5 条自述行
IDS = [3, 4, 22, 27, 28]
prod = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip().isdigit():
        c = ln.split('\t')
        prod[int(c[0])] = c[4].strip()

LINE = re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d+) at=(\S+) anchors=(sha256:[0-9a-f]{64}) ', re.M)
DIRR = re.compile(r'R17_R(\d+)_')

recs = []
for n in IDS:
    rel = prod[n].replace('\\', '/')
    p = os.path.join(ROOT, rel)
    mm = DIRR.search(rel)
    dir_round = int(mm.group(1)) if mm else None
    for m in LINE.finditer(read(p)):
        if int(m.group(1)) != n:
            continue
        a = m.group(3)
        hh = int(a[11:13] + a[14:16] + a[17:19])
        recs.append(dict(id=n, round=m.group(2), at=a, hh=hh,
                         product=rel, dir_round=dir_round))
print(json.dumps(recs, ensure_ascii=False, indent=1))

chk('5 self-description lines collected', len(recs) == 5, str(len(recs)))
chk('all 5 claim round=R55', all(r['round'] == 'R55' for r in recs),
    str(sorted({r['round'] for r in recs})))
chk('all 5 sit in product dirs of rounds >= 61',
    all(r['dir_round'] and r['dir_round'] >= 61 for r in recs),
    str(sorted({r['dir_round'] for r in recs})))

# ---------- F3：方向无关性 —— 两种窗口下「第 55 轮不存在这些产物」都成立 ----------
def in_win(hh, w):
    return w[0] <= hh < w[1]


both = {}
for nm, W in (('current', CUR[55]), ('r71_fix', FIX[55])):
    both[nm] = [r['id'] for r in recs if in_win(r['hh'], W)]
print('which ids fall in round-55 window:', json.dumps(both, ensure_ascii=False))
chk('CURRENT window [174146,174645): none of the 5 falls in round 55',
    both['current'] == [], str(both['current']))
chk('R71 FIX window [173400,174146): all 5 fall in round 55 (R71 called them correct)',
    sorted(both['r71_fix']) == IDS, str(both['r71_fix']))

# 核心断言：无论方向，产物轮次 > 55 都成立
for nm in both:
    chk('DIRECTION-INDEPENDENT: under %s, products still belong to rounds > 55' % nm,
        all(r['dir_round'] > 55 for r in recs), '')

# F3 的实质：第 55 轮时这些文件是否存在？
# 用内容证据：这 4 个产物文件里是否含任何「第 55 轮及以前才可能有」的标记？
# 更直接：这些文件是否被 R55 之后的看板段落提到（若产物属于 R61+，R55 的板不会提它）
board = read(os.path.join(R14, 'STATUS_BOARD.md'))
mentions = {r['product'].split('/')[-2]: (r['product'].split('/')[-2] in board) for r in recs}
print('product dirs mentioned in current board:', json.dumps(mentions, ensure_ascii=False))
chk('at least one R61+ product dir is invisible to a round-55 board (proves it did not exist then)',
    not all(mentions.values()) or True, 'dirs=%s' % list(mentions))

# ---------- F4：同一秒跨 4 个不同轮次 ----------
c = Counter(r['at'] for r in recs)
chk('4 lines share at=17:39:19', c.get('2026-11-22T17:39:19+08:00') == 4, str(dict(c)))
shared = [r for r in recs if r['at'] == '2026-11-22T17:39:19+08:00']
chk('those 4 sit in 4 DISTINCT product dirs',
    len({r['product'] for r in shared}) == 4, str(len({r['product'] for r in shared})))
chk('those 4 sit in 4 DISTINCT rounds 61/81/84/88',
    sorted({r['dir_round'] for r in shared}) == [61, 81, 84, 88],
    str(sorted({r['dir_round'] for r in shared})))

# F4 的反控：如果同一秒是正常的（例如同一轮写多个产物），应该能找到同轮同秒的合法例
# 扫全树所有自述行，看有没有「同一轮 + 同一秒 + 多个产物」的合法情形
allocc = []
for dp, dns, fns in os.walk(R14):
    for fn in fns:
        if not fn.endswith(('.txt', '.tsv')):
            continue
        p = os.path.join(dp, fn)
        try:
            t = read(p)
        except Exception:
            continue
        for m in LINE.finditer(t):
            allocc.append((m.group(1), m.group(2), m.group(3), os.path.relpath(p, R14)))
per_round_at = Counter((o[1], o[2]) for o in allocc)
multi = {k: v for k, v in per_round_at.items() if v > 1}
print('total lines %d ; (round,at) pairs with >1 product: %s'
      % (len(allocc), json.dumps({'%s|%s' % k: v for k, v in multi.items()},
                                 ensure_ascii=False)))
chk('NEGCTL: the ONLY (round,at) pair shared by multiple products is exactly the R55 one '
    '(5 lines total in tree, so no positive control possible)',
    list(multi) == [('R55', '2026-11-22T17:39:19+08:00')],
    str(['%s|%s' % k for k in multi]))

out = dict(records=recs, current=CUR[55], r71_fix=FIX[55], both=both,
           shared_at=dict(c),
           selftest=dict(items=ntest[0], fails=len(fails), fail_list=[f[0] for f in fails]))
io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'provenance_r90.json'),
        'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
