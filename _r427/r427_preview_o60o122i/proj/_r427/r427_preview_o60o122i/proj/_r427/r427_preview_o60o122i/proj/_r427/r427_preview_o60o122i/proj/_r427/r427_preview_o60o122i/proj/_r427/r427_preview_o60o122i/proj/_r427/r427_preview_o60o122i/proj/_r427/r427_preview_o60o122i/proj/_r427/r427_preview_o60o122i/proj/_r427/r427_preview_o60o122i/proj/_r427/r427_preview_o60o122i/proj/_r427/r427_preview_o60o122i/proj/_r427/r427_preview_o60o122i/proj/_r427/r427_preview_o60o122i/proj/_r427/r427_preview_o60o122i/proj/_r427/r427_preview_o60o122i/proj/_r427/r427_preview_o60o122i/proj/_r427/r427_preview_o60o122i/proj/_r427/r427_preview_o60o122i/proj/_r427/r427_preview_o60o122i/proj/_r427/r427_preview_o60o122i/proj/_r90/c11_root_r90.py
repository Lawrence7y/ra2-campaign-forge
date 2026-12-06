# -*- coding: utf-8 -*-
"""R90 主会话：C11 5 FAIL 的根因判定 + 窗口表/自述行的对错归属。

要回答的是三件事，每件都必须能真失败：
  Q1 5 行自述行的 at= 到底落在哪个窗口？(R54 还是 R55)
  Q2 R55 的真实起始边界是什么？(由 before 快照的最后一条轮次标题定，不看 mtime)
  Q3 门禁 C11 的失败是不是判据正确、由数据引起的？(构造反例：若把 round 改成 R54 就通过)

不 import 被审模块的判定结果，只读原始字节与窗口表常量。
"""
import io, os, re, sys, json, hashlib

R14 = os.path.dirname(os.path.abspath(__file__))
R14 = os.path.join(R14, '..', 'lead', 'next_re_20261117_r14')
R14 = os.path.abspath(R14)
ROOT = os.path.dirname(os.path.dirname(R14))
B = os.path.join(R14, 'R17_LEAD_BASELINE')
fails, ntest = [], [0]


def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-58s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok


def read(p):
    return io.open(p, encoding='utf-8', newline='').read()


# ---------- Q2：R55 的真实起始边界（由快照内容定，不用 mtime） ----------
# before_rNN_HHMMSS.md 的语义 = 第 NN 轮开局前的看板。故其最后一条「第 k 轮」标题
# 必为 k == NN-1（R89 已用 53 个快照验证过这条，违反 0 个）。
snaps = ['STATUS_BOARD.before_r54_173400.md',
         'STATUS_BOARD.before_r55_174146.md',
         'STATUS_BOARD.before_r55add_174408.md',
         'STATUS_BOARD.before_r56_174645.md',
         'STATUS_BOARD.before_r56_174659.md']
hdr = re.compile(r'^## .*?R17\s*第\s*(\d+)\s*轮', re.M)
last_round = {}
for s in snaps:
    p = os.path.join(B, s)
    if not os.path.exists(p):
        last_round[s] = None
        continue
    got = [int(x) for x in hdr.findall(read(p))]
    last_round[s] = max(got) if got else None
print('snapshot -> max round header:', json.dumps(last_round, ensure_ascii=False, indent=1))

# 正控：before_r55 的最后标题必须是 54（否则窗口表对 R55 的定义就该改）
chk('before_r55_174146 max header == 54', last_round[snaps[1]] == 54, str(last_round[snaps[1]]))
chk('before_r54_173400 max header == 53', last_round[snaps[0]] == 53, str(last_round[snaps[0]]))
# 反控：before_r56 的最后标题必须是 55（证明命名与内容确实错位一轮）
chk('before_r56_174645 max header == 55', last_round[snaps[3]] == 55, str(last_round[snaps[3]]))

# ---------- Q1：窗口表是外生常量，把它按源码逐条读出来 ----------
src = read(os.path.join(R14, 'recheck_verify.py'))
m = re.search(r'_ROUND_ROWS = \[(.*?)\n\]', src, re.S)
rows = re.findall(r"\((\d+), '(\d{6})', '(\d{6})'", m.group(1))
WIN = {}
for no, s0, s1 in rows:
    WIN[int(no)] = (int(s0), int(s1))
chk('window table parsed', len(WIN) == 22, '%d rows' % len(WIN))
chk('R55 window == [174146, 174645)', WIN[55] == (174146, 174645), str(WIN[55]))
chk('R54 window == [173400, 174146)', WIN[54] == (173400, 174146), str(WIN[54]))

# 窗口表自洽：相邻窗口首尾相接、无空洞无重叠（除 r41 缺档已知）
ks = sorted(WIN)
gaps = [(ks[i], ks[i + 1]) for i in range(len(ks) - 1) if WIN[ks[i]][1] != WIN[ks[i + 1]][0]]
chk('adjacent windows are contiguous', gaps == [], str(gaps))

# ---------- Q1：5 行自述行的 at 落在哪个窗口 ----------
IDS = [3, 4, 22, 27, 28]
prod = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if not ln:
        continue
    c = ln.split('\t')
    if c[0].strip().isdigit() and int(c[0]) in IDS:
        prod[int(c[0])] = c[4].strip().replace('\\', os.sep).replace('/', os.sep)

at_re = re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d+) at=(\S+) ', re.M)
records = []
for n in IDS:
    p = os.path.join(ROOT, prod[n])
    txt = read(p)
    for mm in at_re.finditer(txt):
        if int(mm.group(1)) != n:
            continue
        hhmmss = int(mm.group(3)[11:13] + mm.group(3)[14:16] + mm.group(3)[17:19])
        records.append(dict(id=n, round=mm.group(2), at=mm.group(3), hhmmss=hhmmss))
print('records:', json.dumps(records, ensure_ascii=False, indent=1))

chk('5 records found', len(records) == 5, str(len(records)))
chk('all 5 claim round=R55', all(r['round'] == 'R55' for r in records),
    str(sorted({r['round'] for r in records})))
# 实测：4 行 at=17:39:19，id 4 是 17:40:02（我原先假设 5 行全同，断言 FAIL 后改正）
from collections import Counter
_atc = Counter(r['at'] for r in records)
chk('at values: one shared by 4, id 4 distinct by 43s',
    len(_atc) == 2 and sorted(_atc.values()) == [1, 4], str(dict(_atc)))
chk('id 4 at == 17:40:02', [r['at'] for r in records if r['id'] == 4] ==
    ['2026-11-22T17:40:02+08:00'], str([r['at'] for r in records if r['id'] == 4]))

# 核心判定：17:39:19 落在 R54 而非 R55
for r in records:
    r['in_R54'] = WIN[54][0] <= r['hhmmss'] <= WIN[54][1]
    r['in_R55'] = WIN[55][0] <= r['hhmmss'] <= WIN[55][1]
chk('all 5 at inside R54 window', all(r['in_R54'] for r in records),
    str([r['id'] for r in records if not r['in_R54']]))
chk('none of 5 at inside R55 window', not any(r['in_R55'] for r in records),
    str([r['id'] for r in records if r['in_R55']]))

# 距 R55 开窗还差多少秒
# 注意：HHMMSS 是「数位编码」不是十进制数，174146-173919=227 是错的
# （我第一版就这么算的，断言 FAIL 抓出）。必须换成当日秒数再减。
def _secs(h):
    return (h // 10000) * 3600 + ((h // 100) % 100) * 60 + (h % 100)

chk('_secs encoding sanity: 174146->63706s, 173919->63559s',
    (_secs(174146), _secs(173919)) == (63706, 63559),
    '%d/%d' % (_secs(174146), _secs(173919)))
_d = sorted(_secs(WIN[55][0]) - _secs(r['hhmmss']) for r in records)
chk('every at precedes R55 opening (gaps 104s and 147s)',
    _d == [104, 147, 147, 147, 147], 'gaps=%s (R55 opens 17:41:46)' % _d)
d = _d[-1]

# ---------- Q3：门禁判据本身对不对（可失败性实测） ----------
# 若把同一行的 round 从 R55 改成 R54，at 就应落在窗口内。
# 这是「判据是数据驱动、不是恒假」的正面证据。
sys.path.insert(0, R14)
import recheck_verify as V

anchor4 = None
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip() == '3':
        row = ln.split('\t')
        anchor4 = row[3]
chk('row 3 anchor available', anchor4 is not None, '')

sha = hashlib.sha256(anchor4.encode('utf-8')).hexdigest()
line_r55 = ('DISC_RECHECK discipline=3 round=R55 at=2026-11-22T17:39:19+08:00 '
            'anchors=sha256:%s conclusion=PASS' % sha)
line_r54 = ('DISC_RECHECK discipline=3 round=R54 at=2026-11-22T17:39:19+08:00 '
            'anchors=sha256:%s conclusion=PASS' % sha)

tmp = os.path.join(R14, '_r90_probe.tmp')
try:
    io.open(tmp, 'w', encoding='utf-8', newline='').write(line_r55 + '\n')
    row2 = list(row)
    row2[4] = os.path.relpath(tmp, os.path.dirname(R14))
    ok55, det55 = V.verify_recheck_line(os.path.dirname(R14), row2)
    chk('verifier REJECTS round=R55 with at=17:39:19', not ok55, str(det55)[:60])

    io.open(tmp, 'w', encoding='utf-8', newline='').write(line_r54 + '\n')
    ok54, det54 = V.verify_recheck_line(os.path.dirname(R14), row2)
    chk('verifier ACCEPTS round=R54 with at=17:39:19', ok54, str(det54)[:60])

    # 反控：R54 但 at 越到 R55 之后，应再次被拒 -> 证明窗口判据不是恒真
    io.open(tmp, 'w', encoding='utf-8', newline='').write(
        line_r54.replace('17:39:19', '17:50:00') + '\n')
    ok_bad, det_bad = V.verify_recheck_line(os.path.dirname(R14), row2)
    chk('verifier REJECTS R54 with at=17:50:00', not ok_bad, str(det_bad)[:60])
finally:
    if os.path.exists(tmp):
        os.remove(tmp)

# 另一条反控：at 必须严格晚于立条上界（11:48:35 for id 3）
io.open(os.path.join(R14, '_r90_probe.tmp'), 'w', encoding='utf-8', newline='').write(
    line_r54.replace('17:39:19', '11:48:35') + '\n')
try:
    ok_est, det_est = V.verify_recheck_line(os.path.dirname(R14), row2)
    chk('verifier REJECTS at == establish upper bound', not ok_est, str(det_est)[:60])
finally:
    os.remove(os.path.join(R14, '_r90_probe.tmp'))

out = dict(last_round=last_round, records=records,
           win54=WIN[54], win55=WIN[55], delta_to_r55=d,
           contradict=[r['id'] for r in records if not r['in_R55']],
           selftest=dict(items=ntest[0], fails=len(fails),
                         fail_list=[f[0] for f in fails]))
io.open(os.path.join(R14, '_r90_c11.json'), 'w', encoding='utf-8').write(
    json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
