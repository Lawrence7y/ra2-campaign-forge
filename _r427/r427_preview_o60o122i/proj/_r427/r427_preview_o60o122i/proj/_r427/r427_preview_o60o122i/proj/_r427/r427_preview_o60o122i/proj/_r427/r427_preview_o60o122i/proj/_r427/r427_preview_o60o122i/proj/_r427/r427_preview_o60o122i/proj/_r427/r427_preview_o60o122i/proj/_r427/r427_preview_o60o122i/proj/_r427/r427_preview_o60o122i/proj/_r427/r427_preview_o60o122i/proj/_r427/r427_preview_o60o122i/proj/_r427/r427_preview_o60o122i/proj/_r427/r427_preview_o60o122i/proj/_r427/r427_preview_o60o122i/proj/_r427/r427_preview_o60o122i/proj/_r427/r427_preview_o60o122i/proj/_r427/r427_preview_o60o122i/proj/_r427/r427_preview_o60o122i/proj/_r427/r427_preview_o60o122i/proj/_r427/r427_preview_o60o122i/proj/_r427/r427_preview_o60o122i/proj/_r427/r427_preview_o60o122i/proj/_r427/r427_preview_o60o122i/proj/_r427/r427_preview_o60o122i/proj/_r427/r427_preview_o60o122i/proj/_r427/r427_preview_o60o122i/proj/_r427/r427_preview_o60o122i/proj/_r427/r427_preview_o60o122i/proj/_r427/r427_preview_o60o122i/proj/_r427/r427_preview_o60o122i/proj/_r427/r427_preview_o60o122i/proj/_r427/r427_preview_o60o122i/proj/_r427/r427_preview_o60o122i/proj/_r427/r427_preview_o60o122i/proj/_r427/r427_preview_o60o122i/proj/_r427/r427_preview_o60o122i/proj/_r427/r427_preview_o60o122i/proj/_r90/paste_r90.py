# -*- coding: utf-8 -*-
"""R90 第二问：那 4 条 at=17:39:19 自述行是「真回跑」还是「复制粘贴」？

判据必须能失败。用四条互相独立的证据：
  E1 同一秒出现在 N 个不同轮次的产物里 —— 若是真回跑，各轮产物应各有自己的时刻
  E2 这些行所属产物目录的轮次（R61/R81/R84/R88）全部晚于 R55 —— 若真在 R55 回跑，
     产物不可能落在 R61 及以后的目录里（时间上不可能）
  E3 anchors 的 sha256 是否绑定各自第 4 列锚（若照抄，锚串会与哈希不匹配）
  E4 同一产物里其它 DISC_RECHECK 行的轮次分布（对照组）
"""
import io, os, re, json, hashlib
from collections import Counter, defaultdict

R14 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   '..', 'lead', 'next_re_20261117_r14'))
ROOT = os.path.dirname(os.path.dirname(R14))
fails, ntest = [], [0]


def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-60s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok


def read(p):
    return io.open(p, encoding='utf-8', newline='').read()


# ---------- E1：全树扫 DISC_RECHECK 行，统计 at 值的复用 ----------
# 注意：本树文件行尾混用 LF 与 CRLF。第一版用 ^...conclusion=(\S+)$ 且 re.M，
# 在 CRLF 文件上 $ 前有 \r，\S+ 会吞掉 \r 但随后 $ 失配 —— 实测只找到 3 条而非 4 条，
# 漏的正是 _verdicts.tsv（CRLF）。改为显式允许行尾 \r。
LINE = re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d+) at=(\S+) anchors=(sha256:[0-9a-f]{64}) conclusion=(\S+?)\r?$', re.M)
DIRROUND = re.compile(r'R17_R(\d+)_')

occs = []
for dp, dns, fns in os.walk(R14):
    for fn in fns:
        if not fn.endswith(('.txt', '.tsv', '.md')):
            continue
        p = os.path.join(dp, fn)
        try:
            txt = read(p)
        except Exception:
            continue
        if 'DISC_RECHECK ' not in txt:
            continue
        rel = os.path.relpath(p, R14)
        # 产物目录自带的轮次号（若存在）
        mm = DIRROUND.search(rel.replace(os.sep, '/'))
        dir_r = int(mm.group(1)) if mm else None
        for m in LINE.finditer(txt):
            occs.append(dict(id=int(m.group(1)), round=m.group(2), at=m.group(3),
                             sha=m.group(4), concl=m.group(5), rel=rel, dir_round=dir_r))

print('total DISC_RECHECK lines in tree: %d' % len(occs))
chk('found the 4 suspicious lines', sum(1 for o in occs if o['at'] == '2026-11-22T17:39:19+08:00') == 4,
    str(sum(1 for o in occs if o['at'] == '2026-11-22T17:39:19+08:00')))

susp = [o for o in occs if o['at'] == '2026-11-22T17:39:19+08:00']
chk('4 suspicious lines sit in 4 DISTINCT product dirs',
    len({o['rel'] for o in susp}) == 4, str(len({o['rel'] for o in susp})))
chk('4 suspicious lines sit in 4 DISTINCT rounds (R61/R81/R84/R88)',
    sorted({o['dir_round'] for o in susp}) == [61, 81, 84, 88],
    str(sorted({o['dir_round'] for o in susp})))
# 这 4 条都自称 R55，但产物目录轮次都 > 61
chk('every suspicious line claims R55 while its product dir round >= 61',
    all(o['round'] == 'R55' and o['dir_round'] and o['dir_round'] >= 61 for o in susp),
    str([(o['rel'], o['round'], o['dir_round']) for o in susp]))

# ---------- E4：对照组 —— 全树有多少个「同一 at 被 N 个不同产物目录复用」 ----------
by_at = defaultdict(set)
for o in occs:
    by_at[o['at']].add(o['rel'])
reuse = {k: len(v) for k, v in by_at.items() if len(v) > 1}
print('at values reused across >1 product file: %d of %d distinct at' % (len(reuse), len(by_at)))
chk('at=17:39:19 is the MOST reused at value',
    max(reuse.values()) == 4 and reuse.get('2026-11-22T17:39:19+08:00') == 4,
    'max reuse=%d ; 17:39:19 reuse=%s' % (max(reuse.values()) if reuse else 0,
                                          reuse.get('2026-11-22T17:39:19+08:00')))
chk('no OTHER at value reaches reuse 4', len([k for k, v in reuse.items() if v >= 4]) == 1,
    str([k for k, v in reuse.items() if v >= 4]))

# ---------- E3：anchors 是否与各自第 4 列锚逐字匹配 ----------
rows = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if not ln:
        continue
    c = ln.split('\t')
    if c[0].strip().isdigit():
        rows[int(c[0])] = c
bad = []
for o in susp:
    c = rows.get(o['id'])
    if c is None:
        bad.append((o['id'], 'no row'))
        continue
    want = 'sha256:' + hashlib.sha256(c[3].encode('utf-8')).hexdigest()
    if want != o['sha']:
        bad.append((o['id'], 'sha mismatch'))
chk('all 4 anchors match their own column-4 anchor (not cross-copied)',
    bad == [], str(bad))
# 反控：故意用另一行的锚去算，必须不匹配 -> 证明这条检查有判别力
_other = 'sha256:' + hashlib.sha256(rows[3][3].encode('utf-8')).hexdigest()
chk('NEGCTL: row 3 anchor does NOT validate row 22 line',
    _other != [o for o in susp if o['id'] == 22][0]['sha'], '')

# ---------- E2：轮次可达性 —— R55 < R61/81/84/88，产物不可能先于它存在 ----------
chk('round ordering is strict: 55 < 61 < 81 < 84 < 88', 55 < 61 < 81 < 84 < 88, '')
chk('E2: all 4 product dirs are LATER rounds than the round they claim',
    all(o['dir_round'] > 55 for o in susp), '')
chk('E2: earliest product dir round (61) is 6 rounds after R55',
    min(o['dir_round'] for o in susp) - 55 == 6, str(min(o['dir_round'] for o in susp) - 55))

out = dict(n_occ=len(occs), suspicious=susp,
           reuse={k: v for k, v in sorted(reuse.items(), key=lambda x: -x[1])[:5]},
           selftest=dict(items=ntest[0], fails=len(fails), fail_list=[f[0] for f in fails]))
io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'paste_r90.json'),
        'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
