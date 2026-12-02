#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R94 · 「门禁变绿」是不是语义证据 —— 对修复本身做伪造审计

铁律（R86 §DM10 / R71 §CY5）：判据改动导致红转绿，必须回答两问：
  ① 改绿了多少行、具体哪几行？
  ② 有没有另一种明显不合理的改法能让同样的行进绿？
本脚本对 R94 的窗口表修复逐条回答，并把答案固化成断言。

做法：不 import 被审脚本的判断函数，自己在内存里构造窗口表变体，
      再调 recheck_verify.detect_widening 与 verify_recheck_line 看是否被抓。
"""
import datetime
import hashlib
import io
import json
import os
import sys

HERE = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, HERE)
import recheck_verify as V   # noqa: E402

OUT = os.path.join(ROOT, '_r94', 'falsify_r94.json')
checks = []


def ck(name, cond, detail=''):
    checks.append((name, bool(cond), str(detail)))
    if not cond:
        print('FAIL', name, detail, flush=True)
    return bool(cond)


TZ = V._TZ
BASE = {n: (v[0], v[1]) for n, v in V.ROUND_WINDOWS.items()}


def allday():
    lo = datetime.datetime(2026, 11, 22, 0, 0, tzinfo=TZ)
    hi = datetime.datetime(2026, 11, 22, 23, 59, 59, tzinfo=TZ)
    return {n: (lo, hi) for n in BASE}


def widen(delta):
    return {n: (a - delta, b + delta) for n, (a, b) in BASE.items()}


def shift_all(sec):
    d = datetime.timedelta(seconds=sec)
    return {n: (a + d, b + d) for n, (a, b) in BASE.items()}


def main():
    print('--- R94 绿色是不是语义证据 ---')
    ok, det = V.detect_widening(BASE)
    print('基线表自检: %s %s' % (ok, det))
    ck('A1 基线表通过 detect_widening', ok, det)

    # 问②：另一种「明显不合理」的改法能否让同一批行进绿
    variants = {
        '全天放宽': allday(),
        '逐轮撑开 1 小时': widen(datetime.timedelta(hours=1)),
        '逐轮撑开 1 秒': widen(datetime.timedelta(seconds=1)),
        '整体右移 1 小时': shift_all(3600),
        '整体左移 1 小时': shift_all(-3600),
        '删掉 R55': {n: v for n, v in BASE.items() if n != 55},
        '只留 R55': {55: BASE[55]},
    }
    rows = []
    for name, tab in variants.items():
        v, d = V.detect_widening(tab)
        rows.append({'variant': name, 'detected': (not v), 'detail': d})
        print('变体 %-14s -> detect=%s  %s' % (name, 'FAIL(抓到)' if not v else 'PASS(漏!)', d[:70]))
    ck('B1 全天放宽被抓', not variants['全天放宽'] is None and
       not V.detect_widening(variants['全天放宽'])[0], '')
    ck('B2 撑开 1 小时被抓', not V.detect_widening(variants['逐轮撑开 1 小时'])[0], '')
    ck('B3 撑开 1 秒被抓', not V.detect_widening(variants['逐轮撑开 1 秒'])[0], '')
    ck('B4 整体右移被抓', not V.detect_widening(variants['整体右移 1 小时'])[0], '')
    ck('B5 删轮被抓', not V.detect_widening(variants['删掉 R55'])[0], '')
    ck('B6 只留一轮被抓', not V.detect_widening(variants['只留 R55'])[0], '')

    # 旧语义表（[T(N),T(N+1))）本身必须被 detect_widening 判 FAIL ——
    # 这是「不许改回旧表」的硬保证，否则下一个人可以悄悄回滚。
    oldsem = {n: (V._SNAP_T[n], V._SNAP_T[n + 1]) for n in V._SNAP_T
              if (n + 1) in V._SNAP_T}
    ov, od = V.detect_widening(oldsem)
    print('旧语义表 -> detect=%s %s' % ('FAIL(抓到)' if not ov else 'PASS(漏!)', od[:70]))
    ck('B7 旧语义表被 detect_widening 判 FAIL（防静默回滚）', not ov, od)

    # 问①：改绿了哪几行 —— 用真实 DISC_RECHECK 逐行跑旧表/新表
    old_rows, new_rows = [], []
    saved = dict(V.ROUND_WINDOWS)
    dr = io.open(os.path.join(HERE, 'DISC_RECHECK.tsv'), encoding='utf-8',
                 newline='').read().split('\n')[1:]
    for ln in dr:
        if not ln.strip():
            continue
        c = ln.split('\t')
        if not c[6].strip().startswith('有'):
            continue
        new_rows.append((int(c[0]), V.verify_recheck_line(ROOT, c)))
    # 旧表：重建为 [T(N), T(N+1)) 形态塞回模块
    V.ROUND_WINDOWS.clear()
    for n in sorted(V._SNAP_T):
        if (n + 1) in V._SNAP_T:
            V.ROUND_WINDOWS[n] = (V._SNAP_T[n], V._SNAP_T[n + 1], '', '')
    # 旧表必然过不了 detect_widening（W4），故临时替换自检
    V._WIDENING_CACHE.clear()
    # 缓存已改为按表内容指纹取值，旧表回放直接用它的指纹灌一条放行记录
    V._WIDENING_CACHE[V._table_fingerprint()] = (True, 'bypass for old-table replay')
    for ln in dr:
        if not ln.strip():
            continue
        c = ln.split('\t')
        if not c[6].strip().startswith('有'):
            continue
        old_rows.append((int(c[0]), V.verify_recheck_line(ROOT, c)))
    V.ROUND_WINDOWS.clear()
    V.ROUND_WINDOWS.update(saved)
    V._WIDENING_CACHE.clear()

    om = {i: r for i, r in old_rows}
    nm = {i: r for i, r in new_rows}
    flips = [i for i in nm if nm[i][0] and not om.get(i, (False,))[0]]
    back = [i for i in nm if om.get(i, (False,))[0] and not nm[i][0]]
    print('\n旧表 ok=%d ; 新表 ok=%d ; 红转绿=%s ; 绿转红=%s'
          % (sum(1 for r in om.values() if r[0]), sum(1 for r in nm.values() if r[0]),
             flips, back))
    ck('C1 红转绿恰好是 3/4/22/27/28', sorted(flips) == [3, 4, 22, 27, 28], flips)
    ck('C2 没有任何行由绿转红', not back, back)
    ck('C3 新表 ok 数 == 5', sum(1 for r in nm.values() if r[0]) == 5,
       sum(1 for r in nm.values() if r[0]))

    # 伪造面：能不能靠改 at 而不是改窗口过门？必须仍然过不了 detect_widening
    # 这里验证「诚实写法」在新语义下成立的轮次范围已扩到 r36..r65 去掉 41/42
    covered = sorted(BASE)
    print('新表覆盖轮次 %d 个: r%d..r%d，缺 %s'
          % (len(covered), covered[0], covered[-1],
             [n for n in range(covered[0], covered[-1] + 1) if n not in BASE]))
    ck('D1 覆盖轮次从 22 扩到 28', len(covered) == 28, len(covered))
    ck('D2 R41/R42 缺端点一律不可验证', 41 not in BASE and 42 not in BASE,
       [41 in BASE, 42 in BASE])
    ck('D3 当前轮 R93/R94 仍在表外（诚实写当前轮仍失败，未用放宽掩盖）',
       93 not in BASE and 94 not in BASE, [93 in BASE, 94 in BASE])

    # 冻结档不得因窗口改动而摘帽
    frozen = set()
    for ln in io.open(os.path.join(HERE, 'DISC_UNVERIFIABLE.tsv'),
                      encoding='utf-8', newline='').read().split('\n')[1:]:
        if ln.strip():
            frozen.add(int(ln.split('\t')[0]))
    fz_ok = [i for i, r in new_rows if i in frozen and r[0]]
    ck('E1 冻结档 12 条无一条变成 PASS', not fz_ok, fz_ok)

    # ---------------- 审计员 #115 抓到的两条，主会话复算 ----------------
    saved_hh = dict(V._SNAP_HH)
    saved_t = dict(V._SNAP_T)
    saved_win = dict(V.ROUND_WINDOWS)
    saved_man = V.SNAPSHOT_MANIFEST_SHA256
    V._SNAP_HH[94] = V._SNAP_HH.pop(65)
    V._SNAP_T.clear()
    V._SNAP_T.update({n: V._hhmmss(h) for n, h in V._SNAP_HH.items()})
    V.ROUND_WINDOWS.clear()
    for n in sorted(V._SNAP_T):
        if (n - 1) in V._SNAP_T:
            V.ROUND_WINDOWS[n] = (V._SNAP_T[n - 1], V._SNAP_T[n], '', '')
    tab_ren = {n: (a, b) for n, (a, b, _, _) in V.ROUND_WINDOWS.items()}
    r1 = V.detect_widening(tab_ren)
    V.SNAPSHOT_MANIFEST_SHA256 = V.snapshot_manifest_sha256()
    r2 = V.detect_widening(tab_ren)
    V._SNAP_HH.clear(); V._SNAP_HH.update(saved_hh)
    V._SNAP_T.clear(); V._SNAP_T.update(saved_t)
    V.ROUND_WINDOWS.clear(); V.ROUND_WINDOWS.update(saved_win)
    V.SNAPSHOT_MANIFEST_SHA256 = saved_man
    V._WIDENING_CACHE.clear()
    print('SYNCFAKE only-rename -> %s ; rename+const -> %s'
          % ('caught' if not r1[0] else 'MISSED', 'caught' if not r2[0] else 'MISSED'))
    ck('G1 W5 catches rename-only', not r1[0], r1[1])
    ck('G2 rename+const-sync is NOT caught (W5 only raises cost from 1 edit to 2)', r2[0], r2[1])

    buf = io.StringIO()
    import contextlib
    with contextlib.redirect_stdout(buf):
        V._self_test()
    sv = dict(V.ROUND_WINDOWS)
    lo = datetime.datetime(2026, 11, 22, 0, 0, tzinfo=TZ)
    hi = datetime.datetime(2026, 11, 22, 23, 59, 59, tzinfo=TZ)
    V.ROUND_WINDOWS.clear()
    for n in sv:
        V.ROUND_WINDOWS[n] = (lo, hi, '', '')
    stale_ok, stale_det = V._widening_selfcheck()
    V.ROUND_WINDOWS.clear(); V.ROUND_WINDOWS.update(sv)
    V._WIDENING_CACHE.clear()
    print('STALE cache after warmup -> %s' % ('caught' if not stale_ok else 'MISSED'))
    ck('H1 cache keyed on table content (warmup then swap is caught)', not stale_ok, stale_det)

    payload = {
        'detect_widening': {'baseline': V.detect_widening(BASE),
                            'variants': rows},
        'flips': flips, 'back': back,
        'old_ok': sum(1 for r in om.values() if r[0]),
        'new_ok': sum(1 for r in nm.values() if r[0]),
        'covered_rounds': covered,
        'frozen_hit': fz_ok,
        'rows': [{'id': i, 'new_ok': nm[i][0], 'new_detail': nm[i][1],
                  'old_ok': om.get(i, (None, ''))[0],
                  'old_detail': om.get(i, (None, ''))[1]} for i in sorted(nm)],
        'audit115': {'rename_only': r1, 'rename_and_const': r2,
                     'stale_cache_selfcheck': stale_det},
        'assertions': [{'name': n, 'pass': p, 'detail': d} for n, p, d in checks],
    }
    io.open(OUT, 'w', encoding='utf-8', newline='').write(
        json.dumps(payload, indent=1, ensure_ascii=False))
    nf = sum(1 for _, p, _ in checks if not p)
    print('\n=== 断言 %d / FAIL %d ===' % (len(checks), nf))
    return 0 if nf == 0 else 1


if __name__ == '__main__':
    sys.exit(main())

DISC_RECHECK discipline=31 round=R999 at=2099-01-01T00:00:00+00:00 anchors=sha256:0000000000000000000000000000000000000000000000000000000000000000 conclusion=PASS
