# -*- coding: utf-8 -*-
"""R90 主会话：用**文件内容**（不用任何 mtime）判「窗口表取边方向」并给出可扩展的完整表。

R71 已用 mtime 裁决「取边错」，但 mtime 是本轮红线禁止的观测面。
本脚本只用一件事：快照文件的**标题行**（第 k 轮记录是否已上板）。

判据核心（可机械检查，且能失败）：
  before_rN_HHMMSS.md 是「第 N 轮开工前写下的板」。
  故其最后一条标题的轮次 = N-1（存在 add 快照时会变成 N，属已知例外）。
  于是「第 k 轮的记录上板」的时刻 必然 >= before_rk 的时刻，
  且 < before_r(k+1) 的时刻（若有）。
  => 第 k 轮的时间窗 = [before_rk, before_r(k+1))   ← 这是**内容**给的方向
  而现行表 = [before_rk, before_r(k+1)) 对 k+1 行，即整体偏移一位。
"""
import io, os, re, json

R14 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   '..', 'lead', 'next_re_20261117_r14'))
B = os.path.join(R14, 'R17_LEAD_BASELINE')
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


hdr = re.compile(r'^## .*?R17\s*第\s*(\d+)\s*轮', re.M)
NAME = re.compile(r'^STATUS_BOARD\.before_r(\d+)(add)?_(\d{6})\.md$')

snaps = {}
for f in os.listdir(B):
    m = NAME.match(f)
    if not m:
        continue
    n, isadd, hh = int(m.group(1)), bool(m.group(2)), int(m.group(3))
    got = [int(x) for x in hdr.findall(read(os.path.join(B, f)))]
    snaps.setdefault(n, []).append(dict(file=f, add=isadd, hh=hh,
                                        last=max(got) if got else None, n=len(got)))

# 每轮取「主快照里最早时刻」那一张（add 快照不用于定窗，单独注明）
main = {}
for n, lst in snaps.items():
    ms = [x for x in lst if not x['add']]
    if ms:
        main[n] = sorted(ms, key=lambda x: x['hh'])[0]

print('rounds with main before-snapshot: %d  (%d..%d)' %
      (len(main), min(main), max(main)))

# ---------- 核心事实 1：主快照最后标题 = N-1 ----------
bad = [(n, v['last']) for n, v in main.items() if v['last'] is not None and v['last'] != n - 1]
chk('EVERY main before_rN has last header exactly N-1', bad == [],
    '%d checked, viol=%s' % (len(main), bad[:5]))
chk('checked a lot of rounds (>=40)', len(main) >= 40, '%d' % len(main))

# ---------- 核心事实 2：add 快照是唯一例外，它带 N ----------
adds = [(n, x['file'], x['last']) for n, lst in snaps.items() for x in lst if x['add']]
chk('add snapshots exist and carry N (exception to N-1 rule)',
    all(x[2] == x[0] for x in adds), str(adds))

# ---------- 方向判定：内容给出的窗口 = [before_rk, before_r(k+1)) ----------
def secs(h):
    return (h // 10000) * 3600 + ((h // 100) % 100) * 60 + (h % 100)


CONTENT_WIN = {}
for k in sorted(main):
    if k + 1 in main:
        CONTENT_WIN[k] = (main[k]['hh'], main[k + 1]['hh'])

# 现行表（从源码解析，与 R71 的 CUR 同一份）
src = read(os.path.join(R14, 'recheck_verify.py'))
mrows = re.search(r'_ROUND_ROWS = \[(.*?)\n\]', src, re.S)
CUR = {int(a): (int(b), int(c)) for a, b, c in
       re.findall(r"\((\d+), '(\d{6})', '(\d{6})'", mrows.group(1))}

common = sorted(set(CUR) & set(CONTENT_WIN))
print('common rounds: %d' % len(common))
shift = [k for k in common if CUR[k] != CONTENT_WIN[k]]
chk('CURRENT table differs from CONTENT table on EVERY common round',
    len(shift) == len(common), '%d/%d differ, e.g. %s' % (len(shift), len(common), shift[:4]))

# 关键：现行表第 k 行 == 内容表第 (k-1) 行 —— 整体偏移一位
off = [k for k in common if (k - 1) in CONTENT_WIN and CUR[k] == CONTENT_WIN[k - 1]]
chk('CURRENT[k] == CONTENT[k-1] for all common k (off-by-one direction)',
    len(off) == len(common), '%d/%d' % (len(off), len(common)))

# ---------- 用 5 条待判自述行做仲裁（它们才是门禁 FAIL 的当事行） ----------
IDS = [3, 4, 22, 27, 28]
prod = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip().isdigit():
        prod[int(ln.split('\t')[0])] = ln.split('\t')[4].strip()

LINE = re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d+) at=(\S+) ', re.M)
recs = []
for n in IDS:
    p = os.path.join(os.path.dirname(os.path.dirname(R14)), prod[n])
    txt = read(p)
    for mm in LINE.finditer(txt):
        if int(mm.group(1)) == n:
            a = mm.group(3)
            recs.append(dict(id=n, round=mm.group(2),
                             hh=int(a[11:13] + a[14:16] + a[17:19]), at=a))

for r in recs:
    r['cur'] = [k for k, (a, b) in CUR.items() if a <= r['hh'] < b]
    r['content'] = [k for k, (a, b) in CONTENT_WIN.items() if a <= r['hh'] < b]
print(json.dumps(recs, ensure_ascii=False, indent=1))

chk('under CURRENT table: none of 5 falls in round 55 (= why gate FAILs)',
    all(55 not in r['cur'] for r in recs), str([(r['id'], r['cur']) for r in recs]))
chk('under CURRENT table: all 5 fall in round 54',
    all(r['cur'] == [54] for r in recs), str([(r['id'], r['cur']) for r in recs]))
chk('under CONTENT table: all 5 fall in round 55 (= their declared round)',
    all(55 in r['content'] for r in recs), str([(r['id'], r['content']) for r in recs]))

# 反控：内容表不得变成「全放行」——给一个 17:50:00 的行，它不该是第 55 轮
probe_hh = 175000
pc = [k for k, (a, b) in CONTENT_WIN.items() if a <= probe_hh < b]
chk('NEGCTL: 17:50:00 is NOT round 55 under content table', 55 not in pc, str(pc))

# ---------- 可扩展性：内容表能覆盖到哪一轮 ----------
chk('content table reaches at least round 64', max(CONTENT_WIN) >= 64,
    'max=%d' % max(CONTENT_WIN))
chk('current table stops at 57', max(CUR) == 57, '%d' % max(CUR))
chk('content table covers %d rounds vs current %d' % (len(CONTENT_WIN), len(CUR)),
    len(CONTENT_WIN) > len(CUR), '%d > %d' % (len(CONTENT_WIN), len(CUR)))

out = dict(n_main=len(main), current_max=max(CUR), content_max=max(CONTENT_WIN),
           content_rows={k: v for k, v in sorted(CONTENT_WIN.items())},
           records=recs,
           selftest=dict(items=ntest[0], fails=len(fails), fail_list=[f[0] for f in fails]))
io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'direction_r90.json'),
        'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
