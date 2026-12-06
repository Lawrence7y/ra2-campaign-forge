# -*- coding: utf-8 -*-
"""R94-T3 门禁窗口修复的跨家族审计 (hy4)。

只读 live，产物只写 _r94/_audit3/。不出现反引号。
独立实现 T(N) 重建、新旧窗口、30 行机检；对 A/B/C/D 四方向做攻击。
"""
import io
import os
import re
import sys
import json
import shutil
import hashlib
import subprocess
import contextlib
from datetime import datetime, timedelta, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
OUT = os.path.join(ROOT, '_r94', '_audit3')
SNAPDIR = os.path.join(R14, 'R17_LEAD_BASELINE')
TZ = timezone(timedelta(hours=8))
DATE = (2026, 11, 22)
FROZEN = [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]
OLD_FAIL_IDS = [3, 4, 22, 27, 28]

LOG = []
RESULT = {}


def P(s=''):
    s = str(s)
    LOG.append(s)
    print(s)


def sha256_file(path):
    with io.open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def read_text(path):
    with io.open(path, 'r', encoding='utf-8', errors='replace') as f:
        return f.read()


LIVE_HASH_PATHS = [
    'lead/next_re_20261117_r14/recheck_verify.py',
    'lead/next_re_20261117_r14/check_disc.py',
    'lead/next_re_20261117_r14/DISC_RECHECK.tsv',
    'lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv',
    'lead/next_re_20261117_r14/DISC_ESTABLISH.tsv',
    'lead/next_re_20261117_r14/R14_COMMON.md',
    'lead/next_re_20261117_r14/STATUS_BOARD.md',
    'lead/next_re_20261117_r14/R17_LEAD_BASELINE/STATUS_BOARD.before_r65_184136.md',
]


def live_hashes():
    return {p: sha256_file(os.path.join(ROOT, p)) for p in LIVE_HASH_PATHS}


# ---------------------------------------------------------------------------
# 独立实现：不调用 live 的 load_main_snapshots / ROUND_WINDOWS
# ---------------------------------------------------------------------------
SNAP_RE = re.compile(r'^STATUS_BOARD\.before_r(\d+)_(\d{6})\.md$')


def independent_snapshots():
    """返回 (hh map, dups)。只认严格主快照名，带 add 段的一律排除。"""
    hh, dups = {}, []
    for f in sorted(os.listdir(SNAPDIR)):
        m = SNAP_RE.match(f)
        if not m:
            continue
        n = int(m.group(1))
        h = m.group(2)
        if n in hh:
            dups.append((n, f, h, hh[n]))
            if h < hh[n]:
                hh[n] = h
        else:
            hh[n] = h
    return hh, dups


def hh_to_dt(h):
    return datetime(DATE[0], DATE[1], DATE[2], int(h[0:2]), int(h[2:4]), int(h[4:6]), tzinfo=TZ)


def rebuild_windows(hh):
    T = {n: hh_to_dt(h) for n, h in hh.items()}
    old = {n: (T[n], T[n + 1]) for n in T if (n + 1) in T}
    new = {n: (T[n - 1], T[n]) for n in T if (n - 1) in T}
    return T, old, new


LINE_RE = re.compile(
    r'^DISC_RECHECK discipline=(\d+) round=(R\d{2,3}) at=(\S+) '
    r'anchors=(sha256:[0-9a-f]{64}) conclusion=(\S+)$')
EST_TS = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$')


def load_rows():
    rows = []
    for ln in read_text(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
        if ln:
            rows.append(ln.split('\t'))
    return rows


def load_establish():
    est = {}
    for ln in read_text(os.path.join(R14, 'DISC_ESTABLISH.tsv')).split('\n')[1:]:
        if not ln:
            continue
        c = ln.split('\t')
        est[int(c[0])] = (int(c[2][1:]), datetime.strptime(c[3], '%Y-%m-%dT%H:%M:%S%z'))
    return est


def independent_row_check(root, row, table):
    """独立实现 R1-R6，window 由 table 提供。返回 dict。"""
    out = {'id': int(row[0]), 'ok': False, 'reason': '', 'at': None,
           'round': None, 'window': None, 'product': row[4]}
    if len(row) != 7:
        out['reason'] = 'R0 cols'
        return out
    n = int(row[0])
    ap = row[4].replace('\\', os.sep).replace('/', os.sep)
    if not os.path.isabs(ap):
        ap = os.path.join(root, ap)
    if not os.path.isfile(ap):
        out['reason'] = 'R1 missing product'
        return out
    hits = []
    for l in read_text(ap).splitlines():
        if l.startswith('DISC_RECHECK ') and re.search(r'\bdiscipline=%d\b' % n, l):
            hits.append(l)
    if len(hits) != 1:
        out['reason'] = 'R1 count=%d' % len(hits)
        return out
    m = LINE_RE.match(hits[0])
    if not m:
        out['reason'] = 'R1 regex'
        return out
    ds, rs, ats, anch, concl = m.groups()
    if not re.fullmatch(r'[1-9]\d*', ds) or int(ds) != n:
        out['reason'] = 'R2 discipline'
        return out
    if not EST_TS.match(ats):
        out['reason'] = 'R3 bad at'
        return out
    try:
        at = datetime.strptime(ats, '%Y-%m-%dT%H:%M:%S%z')
    except ValueError:
        out['reason'] = 'R3 bad at'
        return out
    out['at'] = ats
    out['round'] = rs
    est = load_establish()
    if n not in est:
        out['reason'] = 'R3 no establish'
        return out
    er, ea = est[n]
    if at <= ea:
        out['reason'] = 'R3 at<=establish'
        return out
    rno = int(rs[1:])
    if rno <= er:
        out['reason'] = 'R4 round<=establish'
        return out
    win = table.get(rno)
    if win is None:
        out['reason'] = 'R4 no window R%d' % rno
        return out
    out['window'] = [win[0].isoformat(), win[1].isoformat()]
    if not (win[0] <= at <= win[1]):
        out['reason'] = 'R4 outside window'
        return out
    want = 'sha256:' + hashlib.sha256(row[3].encode('utf-8')).hexdigest()
    if anch != want:
        out['reason'] = 'R5 anchors'
        return out
    if concl not in ('PASS', 'FAIL', 'UNKNOWN'):
        out['reason'] = 'R6 conclusion'
        return out
    out['ok'] = True
    out['reason'] = 'ok'
    return out


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main():
    h_before = live_hashes()
    rv_path = os.path.join(R14, 'recheck_verify.py')
    rv_sha = h_before['lead/next_re_20261117_r14/recheck_verify.py']
    sys.path.insert(0, R14)
    import recheck_verify as rv

    P('AUDIT START')
    P('live recheck_verify.py sha256 = %s' % rv_sha)
    P('W5 present = %s' % hasattr(rv, 'SNAPSHOT_MANIFEST_SHA256'))
    P('module doc mentions W5 = %s' % ('W5' in read_text(rv_path)))

    # ---------- A1 ----------
    hh, dups = independent_snapshots()
    T, old_tab, new_tab = rebuild_windows(hh)
    P('')
    P('=== A1 独立重建 ===')
    P('主快照轮数=%d 重复=%d 旧表窗口=%d 新表窗口=%d' % (len(hh), len(dups), len(old_tab), len(new_tab)))
    P('快照轮次=%s' % sorted(hh))
    P('端点缺失轮=%s' % sorted(set(range(35, 66)) - set(hh)))
    rows = load_rows()
    P('DISC_RECHECK 行数=%d' % len(rows))
    old_res = [independent_row_check(ROOT, r, old_tab) for r in rows]
    new_res = [independent_row_check(ROOT, r, new_tab) for r in rows]
    old_ok = [x['id'] for x in old_res if x['ok']]
    new_ok = [x['id'] for x in new_res if x['ok']]
    flipped_up = sorted(set(new_ok) - set(old_ok))
    flipped_down = sorted(set(old_ok) - set(new_ok))
    P('旧语义 ok=%d ids=%s' % (len(old_ok), old_ok))
    P('新语义 ok=%d ids=%s' % (len(new_ok), new_ok))
    P('翻转 PASS=%s 翻转 FAIL=%s' % (flipped_up, flipped_down))
    RESULT['A1'] = {
        'snapshot_rounds': sorted(hh), 'snapshot_count': len(hh), 'dup_count': len(dups),
        'old_window_count': len(old_tab), 'new_window_count': len(new_tab),
        'total_rows': len(rows), 'old_ok': old_ok, 'new_ok': new_ok,
        'flipped_to_pass': flipped_up, 'flipped_to_fail': flipped_down,
        'old_details': [{k: x[k] for k in ('id', 'ok', 'reason')} for x in old_res],
        'new_details': [{k: x[k] for k in ('id', 'ok', 'reason')} for x in new_res],
    }

    # ---------- A2 ----------
    P('')
    P('=== A2 新语义是否靠放宽取胜 ===')
    live_tab = {n: (v[0], v[1]) for n, v in rv.ROUND_WINDOWS.items()}
    shifted = {n: (T[n], T[n + 1]) for n in new_tab if (n + 1) in T}
    expanded = {n: (a - timedelta(seconds=1), b + timedelta(seconds=1))
                for n, (a, b) in new_tab.items()}
    shift_res = [independent_row_check(ROOT, r, shifted) for r in rows]
    expand_res = [independent_row_check(ROOT, r, expanded) for r in rows]
    shift_ok = [x['id'] for x in shift_res if x['ok']]
    expand_ok = [x['id'] for x in expand_res if x['ok']]
    shift_det = rv.detect_widening(shifted)
    expand_det = rv.detect_widening(expanded)
    good_det = rv.detect_widening(live_tab)
    P('新表整体平移一轮(等价旧语义): 窗口=%d ok=%d ids=%s detect=%s %s'
      % (len(shifted), len(shift_ok), shift_ok, shift_det[0], shift_det[1]))
    P('新表每轮撑开 1 秒: 窗口=%d ok=%d ids=%s detect=%s %s'
      % (len(expanded), len(expand_ok), expand_ok, expand_det[0], expand_det[1]))
    P('原表 detect=%s %s' % (good_det[0], good_det[1]))
    RESULT['A2'] = {
        'shift_one_round': {'windows': len(shifted), 'ok_ids': shift_ok,
                            'detect_ok': shift_det[0], 'detect_detail': shift_det[1]},
        'expand_one_second_each_side': {'windows': len(expanded), 'ok_ids': expand_ok,
                                        'detect_ok': expand_det[0], 'detect_detail': expand_det[1]},
        'live_table_detect': {'ok': good_det[0], 'detail': good_det[1]},
    }

    # ---------- A3 ----------
    P('')
    P('=== A3 detect_widening 恒真检验 (8 个坏表) ===')
    good = live_tab
    bad_tables = []
    bad_tables.append(('B1 空表', {}))
    bad_tables.append(('B2 单轮空窗', {**good, 36: (T[36], T[36])}))
    bad_tables.append(('B3 R55 下界前移 1 秒',
                       {**good, 55: (T[54] - timedelta(seconds=1), T[55])}))
    bad_tables.append(('B4 R55 上界后移 1 秒',
                       {**good, 55: (T[54], T[55] + timedelta(seconds=1))}))
    bad_tables.append(('B5 全天窗口',
                       {n: (datetime(2026, 11, 22, 0, 0, tzinfo=TZ),
                            datetime(2026, 11, 22, 23, 59, 59, tzinfo=TZ)) for n in good}))
    bad_tables.append(('B6 删除 R55', {n: v for n, v in good.items() if n != 55}))
    bad_tables.append(('B7 R55 与 R56 重叠',
                       {**good, 55: (T[54], T[55] + timedelta(seconds=30))}))
    bad_tables.append(('B8 新增伪造轮 R094',
                       {**good, 94: (T[64], T[65])}))
    det_results = []
    for name, tab in bad_tables:
        ok, detail = rv.detect_widening(tab)
        det_results.append({'name': name, 'ok': ok, 'detail': detail})
        P('%-26s ok=%-5s %s' % (name, ok, detail))
    leaked = [d['name'] for d in det_results if d['ok']]
    P('漏过数量=%d 漏过=%s' % (len(leaked), leaked))
    RESULT['A3'] = {'bad_table_count': len(bad_tables), 'results': det_results,
                    'leaked': leaked, 'good_table_ok': good_det[0]}

    # ---------- B4 ----------
    P('')
    P('=== B4 冻结档 12 id 是否获得通过自述行 ===')
    frozen_live = []
    for ln in read_text(os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')).split('\n')[1:]:
        if ln:
            frozen_live.append(int(ln.split('\t')[0]))
    frozen_pass = []
    frozen_checked = []
    for r in rows:
        n = int(r[0])
        if n not in FROZEN:
            continue
        ok, detail = rv.verify_recheck_line(ROOT, r)
        frozen_checked.append({'id': n, 'col7': r[6], 'ok': ok, 'detail': detail[:90]})
        if ok:
            frozen_pass.append(n)
    P('冻结档 ids=%s' % sorted(frozen_live))
    P('冻结档中 col7 声称有回跑的=%d' % sum(1 for x in frozen_checked if x['col7'].startswith('有')))
    P('冻结档获得通过自述行=%d ids=%s' % (len(frozen_pass), frozen_pass))
    P('R87-T2 违规数=%d' % len(frozen_pass))
    RESULT['B4'] = {'frozen_ids': sorted(frozen_live), 'checked': frozen_checked,
                    'passing_ids': frozen_pass, 'r87_t2_violations': len(frozen_pass)}

    # ---------- B5/B6 ----------
    P('')
    P('=== B5/B6 五条新通过纪律的窗口三元组与 mtime 对照 ===')
    five = []
    for n in OLD_FAIL_IDS:
        r = [x for x in rows if int(x[0]) == n][0]
        ok, detail = rv.verify_recheck_line(ROOT, r)
        res = [x for x in new_res if x['id'] == n][0]
        ap = r[4].replace('\\', os.sep).replace('/', os.sep)
        ap = ap if os.path.isabs(ap) else os.path.join(ROOT, ap)
        mtime = datetime.fromtimestamp(os.stat(ap).st_mtime, TZ)
        at = datetime.strptime(res['at'], '%Y-%m-%dT%H:%M:%S%z')
        diff = (mtime - at).total_seconds()
        five.append({'id': n, 'live_verify_ok': ok, 'round': res['round'],
                     'lo': res['window'][0], 'hi': res['window'][1], 'at': res['at'],
                     'product_mtime': mtime.isoformat(), 'mtime_minus_at_seconds': round(diff, 3),
                     'product': r[4]})
        P('id=%d ok=%s round=%s lo=%s hi=%s at=%s' %
          (n, ok, res['round'], res['window'][0], res['window'][1], res['at']))
        P('        mtime=%s mtime-at=%.3f 秒' % (mtime.isoformat(), diff))
    RESULT['B5_B6'] = five

    # ---------- C7 ----------
    P('')
    P('=== C7 诚实写当前轮 R94 / 缺端点 R41 R42 ===')
    base_row = [x for x in rows if int(x[0]) == 3][0]
    c7 = []
    for rno in (41, 42, 94):
        fake = list(base_row)
        ap = fake[4].replace('\\', os.sep).replace('/', os.sep)
        tmp_prod = os.path.join(OUT, '_c7_probe_%d.txt' % rno)
        line = [l for l in read_text(base_row[4].replace('\\', '/')).splitlines()
                if l.startswith('DISC_RECHECK ') and 'discipline=3' in l][0]
        rno_line = re.search(r'round=R\d+', line).group(0)
        line = line.replace(rno_line, 'round=R%03d' % rno)
        with io.open(tmp_prod, 'w', encoding='utf-8', newline='') as f:
            f.write(line + '\n')
        fake[4] = os.path.relpath(tmp_prod, ROOT)
        ok, detail = rv.verify_recheck_line(ROOT, fake)
        c7.append({'round': rno, 'ok': ok, 'detail': detail})
        P('round=R%03d ok=%s detail=%s' % (rno, ok, detail))
        os.remove(tmp_prod)
    RESULT['C7'] = c7

    # ---------- C8 ----------
    P('')
    P('=== C8 改文件名即可改判据的通路 ===')
    manifest_before = rv.snapshot_manifest_sha256()
    P('当前清单摘要=%s 登记值=%s' % (manifest_before, rv.SNAPSHOT_MANIFEST_SHA256))
    sim_hh = dict(hh)
    sim_hh.pop(65, None)
    sim_hh[94] = hh[65]
    sim_T, sim_old, sim_new = rebuild_windows(sim_hh)
    sim_manifest = hashlib.sha256(
        '\n'.join('%d %s' % kv for kv in sorted(sim_hh.items())).encode('utf-8')).hexdigest()
    sim_tab = {n: (v[0], v[1]) for n, v in sim_new.items()}
    P('模拟把 r65 改名为 r94: 新清单摘要=%s R94 是否有窗=%s 窗口数=%d' %
      (sim_manifest, 94 in sim_tab, len(sim_tab)))

    saved = {
        'SNAP_HH': rv._SNAP_HH, 'SNAP_T': rv._SNAP_T, 'DUP': rv._DUP_SNAPSHOTS,
        'WIN': rv.ROUND_WINDOWS, 'MAN': rv.SNAPSHOT_MANIFEST_SHA256,
        'CACHE': list(rv._WIDENING_CACHE),
    }
    c8 = {}
    try:
        # 情形 1: 当前 live，W5 开着
        rv._SNAP_HH = sim_hh
        rv._SNAP_T = sim_T
        rv.ROUND_WINDOWS = {n: (v[0], v[1], '', '') for n, v in sim_new.items()}
        rv._WIDENING_CACHE = []
        ok1, d1 = rv.detect_widening({n: (v[0], v[1]) for n, v in rv.ROUND_WINDOWS.items()})
        P('当前 live W5 开启: detect=%s %s' % (ok1, d1))
        c8['live_w5_on'] = {'ok': ok1, 'detail': d1}

        # 情形 2: 抹掉 W5 (等价于 R94 初版 / 老代码只看 W1..W4)
        rv.SNAPSHOT_MANIFEST_SHA256 = sim_manifest
        rv._WIDENING_CACHE = []
        ok2, d2 = rv.detect_widening({n: (v[0], v[1]) for n, v in rv.ROUND_WINDOWS.items()})
        P('抹掉 W5 只留 W1..W4: detect=%s %s' % (ok2, d2))
        c8['w5_bypassed'] = {'ok': ok2, 'detail': d2}

        # 情形 3: 双改名 r64->r93 r65->r94，造出 R94 窗口并写伪造行
        sim2 = dict(hh)
        sim2.pop(64, None)
        sim2.pop(65, None)
        sim2[93] = hh[64]
        sim2[94] = hh[65]
        T2, o2, n2 = rebuild_windows(sim2)
        rv._SNAP_HH = sim2
        rv._SNAP_T = T2
        rv.ROUND_WINDOWS = {n: (v[0], v[1], '', '') for n, v in n2.items()}
        man2 = hashlib.sha256(
            '\n'.join('%d %s' % kv for kv in sorted(sim2.items())).encode('utf-8')).hexdigest()
        rv.SNAPSHOT_MANIFEST_SHA256 = man2
        rv._WIDENING_CACHE = []
        ok3, d3 = rv.detect_widening({n: (v[0], v[1]) for n, v in rv.ROUND_WINDOWS.items()})
        w94 = n2.get(94)
        P('双改名后 R94 窗口=%s detect=%s' %
          ([w94[0].isoformat(), w94[1].isoformat()] if w94 else None, ok3))
        forged = list(base_row)
        prod = os.path.join(OUT, '_c8_forged.txt')
        with io.open(prod, 'w', encoding='utf-8', newline='') as f:
            f.write('probe\n')
        forged[4] = prod
        at_forged = datetime(2026, 11, 22, 18, 40, 0, tzinfo=TZ).isoformat()
        anchor = 'sha256:' + hashlib.sha256(forged[3].encode('utf-8')).hexdigest()
        with io.open(prod, 'w', encoding='utf-8', newline='') as f:
            f.write('DISC_RECHECK discipline=3 round=R94 at=%s anchors=%s conclusion=PASS\n'
                    % (at_forged, anchor))
        ok4, d4 = rv.verify_recheck_line(ROOT, forged)
        P('伪造 round=R94 at=18:40:00 的机检结果: ok=%s %s' % (ok4, d4))
        os.remove(prod)
        c8['double_rename'] = {
            'r94_window': [w94[0].isoformat(), w94[1].isoformat()] if w94 else None,
            'detect_ok': ok3, 'detect_detail': d3,
            'forged_verify_ok': ok4, 'forged_verify_detail': d4,
        }
    finally:
        rv._SNAP_HH = saved['SNAP_HH']
        rv._SNAP_T = saved['SNAP_T']
        rv._DUP_SNAPSHOTS = saved['DUP']
        rv.ROUND_WINDOWS = saved['WIN']
        rv.SNAPSHOT_MANIFEST_SHA256 = saved['MAN']
        rv._WIDENING_CACHE = saved['CACHE']
    RESULT['C8'] = c8

    # ---------- D9 ----------
    P('')
    P('=== D9 live self-test 原样运行 ===')
    p9 = subprocess.run([sys.executable, os.path.join(R14, 'recheck_verify.py'), '--self-test'],
                        cwd=ROOT, capture_output=True, text=True, timeout=300)
    out9 = p9.stdout + p9.stderr
    for l in out9.splitlines():
        P(l)
    items9 = []
    for m in re.finditer(r'^(\S+.*?)\s+ok=(\w+)\s+expect=(\w+)\s+(PASS|FAIL)', out9, re.M):
        items9.append({'name': m.group(1).strip(), 'ok': m.group(2),
                       'expect': m.group(3), 'result': m.group(4)})
    m9 = re.search(r'SELFTEST (\w+) \((\d+)/(\d+)\)', out9)
    P('SELFTEST 汇总=%s 退出码=%d 条目=%d' %
      (m9.group(0) if m9 else 'NONE', p9.returncode, len(items9)))
    RESULT['D9'] = {'exit_code': p9.returncode,
                    'summary': m9.group(0) if m9 else None,
                    'items': items9, 'raw': out9}

    # ---------- D10 ----------
    P('')
    P('=== D10 内存打补丁把窗口表改成全天后跑 self-test ===')
    allday = {n: (datetime(2026, 11, 22, 0, 0, tzinfo=TZ),
                  datetime(2026, 11, 22, 23, 59, 59, tzinfo=TZ))
              for n in rv.ROUND_WINDOWS}

    def run_selftest_inproc(cache_cold):
        saved_tab = {n: (v[0], v[1]) for n, v in rv.ROUND_WINDOWS.items()}
        saved_cache = list(rv._WIDENING_CACHE)
        try:
            rv.ROUND_WINDOWS = {n: (a, b, '', '') for n, (a, b) in allday.items()}
            rv._WIDENING_CACHE = [] if cache_cold else [
                (True, 'primed good result')]
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rv._self_test()
            o = buf.getvalue()
            its = []
            for m in re.finditer(r'^(\S+.*?)\s+ok=(\w+)\s+expect=(\w+)\s+(PASS|FAIL)', o, re.M):
                its.append({'name': m.group(1).strip(), 'ok': m.group(2),
                            'expect': m.group(3), 'result': m.group(4)})
            sm = re.search(r'SELFTEST (\w+) \((\d+)/(\d+)\)', o)
            fails = [x['name'] for x in its if x['result'] == 'FAIL']
            return {'summary': sm.group(0) if sm else None,
                    'failures': fails, 'items': its, 'raw': o}
        finally:
            rv.ROUND_WINDOWS = {n: (a, b, '', '') for n, (a, b) in saved_tab.items()}
            rv._WIDENING_CACHE = saved_cache

    d10a = run_selftest_inproc(True)
    d10b = run_selftest_inproc(False)
    P('缓存冷启动打补丁: %s 失败项=%s' % (d10a['summary'], d10a['failures']))
    P('缓存预热后打补丁: %s 失败项=%s' % (d10b['summary'], d10b['failures']))
    RESULT['D10'] = {'cache_cold': d10a, 'cache_primed': d10b}

    # ---------- 控制组与断言 ----------
    P('')
    P('=== 控制组断言 ===')
    controls = [
        ('POS-1 真实好表 detect_widening 必须 PASS', good_det[0] is True),
        ('POS-2 旧 FAIL 五条在新表下独立机检必须全 PASS',
         all(x in new_ok for x in OLD_FAIL_IDS)),
        ('POS-3 新表 30 行独立机检 ok 数必须为 5', len(new_ok) == 5),
        ('NEG-1 旧语义独立机检必须 0 ok', len(old_ok) == 0),
        ('NEG-2 八个坏表必须全部被 detect_widening 拒绝', len(leaked) == 0),
        ('NEG-3 平移一轮后的表必须 0 ok', len(shift_ok) == 0),
        ('NEG-4 全天补丁下 self-test 必须 FAIL', d10a['failures'] != []),
        ('NEG-5 诚实 R94 必须 no window',
         all(not x['ok'] and 'no round window' in x['detail'] for x in c7 if x['round'] == 94)),
    ]
    for name, cond in controls:
        P('%s: %s' % (name, 'PASS' if cond else 'FAIL'))
        assert cond, name
    RESULT['CONTROLS'] = [{'name': n, 'pass': bool(c)} for n, c in controls]

    h_after = live_hashes()
    changed = [p for p in LIVE_HASH_PATHS if h_before[p] != h_after[p]]
    P('')
    P('=== live SHA256 前后对比 ===')
    P('审计开始前 live recheck_verify.py = %s' % rv_sha)
    P('本脚本运行期间变更的 live 文件数=%d %s' % (len(changed), changed))
    P('如前述，本脚本启动前 live recheck_verify.py 已被外部从 f13e81d9e202d20f... 改为 %s' % rv_sha)
    RESULT['SHA256'] = {
        'before': h_before, 'after': h_after,
        'changed_during_this_script': changed,
        'external_change_noted': {
            'observed_initial': 'f13e81d9e202d20f1681b434077b1dac4e6272ea913facfc8a7934e2fdc42741',
            'observed_at_script_start': rv_sha,
        },
    }

    with io.open(os.path.join(OUT, 'audit3.json'), 'w', encoding='utf-8') as f:
        json.dump(RESULT, f, ensure_ascii=False, indent=2)
    with io.open(os.path.join(OUT, 'audit3.log'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(LOG) + '\n')
    P('')
    P('AUDIT DONE')


if __name__ == '__main__':
    main()
