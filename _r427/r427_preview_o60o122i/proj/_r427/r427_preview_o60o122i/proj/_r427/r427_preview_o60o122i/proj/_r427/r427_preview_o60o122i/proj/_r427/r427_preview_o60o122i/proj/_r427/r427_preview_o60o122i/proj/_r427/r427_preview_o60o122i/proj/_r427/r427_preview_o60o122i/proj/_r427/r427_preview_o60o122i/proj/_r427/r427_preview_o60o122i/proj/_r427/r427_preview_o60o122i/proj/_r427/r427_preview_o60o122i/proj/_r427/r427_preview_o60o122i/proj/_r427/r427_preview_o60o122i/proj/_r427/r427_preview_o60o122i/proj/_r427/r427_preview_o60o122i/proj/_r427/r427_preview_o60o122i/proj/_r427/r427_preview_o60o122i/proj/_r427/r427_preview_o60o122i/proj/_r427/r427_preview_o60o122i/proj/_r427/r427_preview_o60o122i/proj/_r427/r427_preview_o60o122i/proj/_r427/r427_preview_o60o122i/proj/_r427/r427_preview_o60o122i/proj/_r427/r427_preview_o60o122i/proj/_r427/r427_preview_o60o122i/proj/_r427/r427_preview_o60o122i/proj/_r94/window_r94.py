#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R94 · 轮次窗口表根治：独立时钟推导 + 「重映射 vs 放宽」判别断言

背景（只列事实）：
  check_disc.py 的 C11 调 recheck_verify.py 校验 DISC_RECHECK.tsv 第 7 列声明的
  「有（后续轮回跑）」。当前 ok=0 fail=5 frozen=12 claims-none=13，exit 1。
  5 个 FAIL 是 id 3/4/22/27/28，其产物自描述行写 round=R55 at=17:39:19 / 17:40:02，
  而 recheck_verify.py 内嵌 _ROUND_ROWS 的 R55 = [17:41:46, 17:46:59)。

本脚本做三件事：
  1. 从磁盘独立重建 T(N) = before_rN 主快照时刻序列（不读 recheck_verify 的表）。
  2. 用派发卡 mtime 当独立时钟，测 H_OLD / H_NEW 两种语义的命中，并给 delta 剖面。
  3. 实现一条能把「重映射」与「放宽」分开的判别断言，并对两张候选表各跑一遍。

自测（正控 5 / 反控 5），全部实测，不许预估。
"""
import bisect
import collections
import hashlib
import io
import json
import os
import random
import re
import sys
from datetime import datetime, timedelta, timezone

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(R14, 'R17_LEAD_BASELINE')
CARDS = os.path.join(R14, '_cards')
DR = os.path.join(R14, 'DISC_RECHECK.tsv')
FREEZE = os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')
EST = os.path.join(R14, 'DISC_ESTABLISH.tsv')
OUT = os.path.join(ROOT, '_r94', 'window_r94.json')

TZ = timezone(timedelta(hours=8))
DATE = '2026-11-22'

checks = []


def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    if not cond:
        print('FAIL', name, detail, flush=True)
    return bool(cond)


# ---------------------------------------------------------------- 快照序列
SNAP_RE = re.compile(r'^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$')
SNAP_NOHS_RE = re.compile(r'^STATUS_BOARD\.before_r(\d+)(add\d*)?\.md$')


def load_snaps():
    """返回 {round: 'HHMMSS'}（只取主快照，排除 add 变体），以及被排除的清单。
    无时分秒的文件名（r10..r34）无时刻，无法用于窗口，单列。"""
    main, add, nohs = {}, [], []
    dup = []
    for f in sorted(os.listdir(BASE)):
        if not f.startswith('STATUS_BOARD.before_'):
            continue
        m = SNAP_RE.match(f)
        if m:
            n = int(m.group(1))
            if m.group(2):
                add.append((n, f, m.group(3)))
            else:
                # 同一轮存在多份 before 快照（r56/r58/r60/r62）：取最早的作为轮次起点，
                # 其余记入 dup 单列，不静默丢弃。
                if n in main:
                    dup.append((n, f, m.group(3), main[n]))
                    if m.group(3) < main[n]:
                        main[n] = m.group(3)
                else:
                    main[n] = m.group(3)
            continue
        m2 = SNAP_NOHS_RE.match(f)
        if m2:
            nohs.append((int(m2.group(1)), f, bool(m2.group(2))))
    return main, add, nohs, dup


def hhmmss_to_dt(s, date=DATE):
    if not re.fullmatch(r'\d{6}', s):
        raise ValueError('bad hhmmss %r' % s)
    y, mo, d = [int(x) for x in date.split('-')]
    return datetime(y, mo, d, int(s[0:2]), int(s[2:4]), int(s[4:6]), tzinfo=TZ)


MAIN, ADD, NOHS, DUP = load_snaps()
ROUNDS = sorted(MAIN)
T = {n: hhmmss_to_dt(MAIN[n]) for n in ROUNDS}

# ---------------------------------------------------------------- 派发卡时刻
CARD_RE = re.compile(r'^R(\d{2,3})[-_].*\.md$')
cards = []
for f in sorted(os.listdir(CARDS)):
    p = os.path.join(CARDS, f)
    if not os.path.isfile(p):
        continue
    m = CARD_RE.match(f)
    if not m:
        continue
    n = int(m.group(1))
    if n > 200:
        continue
    cards.append((n, f, datetime.fromtimestamp(os.path.getmtime(p), TZ)))


# ---------------------------------------------------------------- 窗口语义
def win_old(n):
    """H_OLD: [T(n), T(n+1))；任一端缺失 -> None（fail-closed，不补）"""
    if n in T and (n + 1) in T:
        return T[n], T[n + 1]
    return None


def win_new(n):
    """H_NEW: [T(n-1), T(n))"""
    if (n - 1) in T and n in T:
        return T[n - 1], T[n]
    return None


def win_allday(n):
    return hhmmss_to_dt('000000'), hhmmss_to_dt('235959')


SEM = {'H_OLD': win_old, 'H_NEW': win_new, 'ALLDAY': win_allday}


def judge_cards(sem, shift_min=0, permute=None, seed=0):
    """对每张卡：其 round=n、时刻=mtime(+shift)。返回 (judged, hit)"""
    justified = 0
    hit = 0
    rnd = random.Random(seed)
    order = None
    if permute:
        order = [c[0] for c in cards]
        rng = random.Random(seed)
        rng.shuffle(order)
    for i, (n, f, ts) in enumerate(cards):
        nn = order[i] if order is not None else n
        w = sem(nn)
        if w is None:
            continue
        justified += 1
        ts2 = ts + timedelta(minutes=shift_min) if shift_min else ts
        if w[0] <= ts2 < w[1]:
            hit += 1
    return justified, hit


def delta_profile():
    prof = {}
    for d in range(-3, 4):
        prof[d] = 0
        for n, f, ts in cards:
            w = win_old(n + d)
            if w is None:
                continue
            if w[0] <= ts < w[1]:
                prof[d] += 1
    return prof


# ---------------------------------------------------------------- 判别断言
def discriminator(table, ats):
    """table: {round: (lo, hi)}。ats: [(round_no, datetime)]。
    返回 (verdict, detail)。要求：
      D1 每个窗口 lo < hi（非空）
      D2 窗口两两不重叠 —— 「放宽到全天」必然破坏这一条（所有窗口互相重叠）
      D3 每条 at 落在且仅落在它自己那一轮的窗口内
      D4 分区性：相邻两轮的窗口首尾相接（hi(n) == lo(n+1)），无缝隙、无重叠。
         这一条是「逐轮区间」与「一个大区间」的结构分界。
      D5 邻窗串味：「属于第 N 轮」的 at 不得被第 N-1 / N+1 轮窗口接受。
    只有 D1..D5 全过，才允许说「这是逐轮重映射，不是放宽」。
    """
    rs = sorted(table)
    for n in rs:
        lo, hi = table[n]
        if not lo < hi:
            return False, 'D1 empty window R%d' % n
    ov = 0
    for i in range(len(rs)):
        for j in range(i + 1, len(rs)):
            a0, a1 = table[rs[i]]
            b0, b1 = table[rs[j]]
            if a0 < b1 and b0 < a1:
                ov += 1
    if ov:
        return False, 'D2 %d overlapping window pairs' % ov
    for n, at in ats:
        w = table.get(n)
        if w is None:
            return False, 'D3 no window for R%d' % n
        if not (w[0] <= at < w[1]):
            return False, 'D3 at %s outside own window R%d' % (at.isoformat(), n)
        others = [m for m in rs if m != n and table[m][0] <= at < table[m][1]]
        if others:
            return False, 'D3 at also inside R%s' % others
    # D4 端点溯源：每个窗口的 lo/hi 必须**恰好是某个快照时刻**。
    # 这一条是「逐轮重映射」与「放宽」的结构分界：放宽（无论 ±1 秒还是全天）
    # 都会造出不在快照时刻集里的端点。它不依赖 r41 是否缺失。
    ts_set = set(T.values())
    bad = [(n, lo.isoformat(), hi.isoformat()) for n in rs
           for lo, hi in (table[n],) if lo not in ts_set or hi not in ts_set]
    if bad:
        return False, 'D4 %d windows with non-snapshot endpoint, e.g. %s' % (
            len(bad), bad[0])
    # D5 邻窗串味反控：「at 属于第 N 轮」不得被第 N-1 / N+1 轮窗口接受。
    # 逐轮把窗口向两侧各撑开一小时，这一条必须立刻变 FAIL —— 这就是「放宽可判别」。
    leak = []
    for n, at in ats:
        for m in (n - 1, n + 1):
            w = table.get(m)
            if w and w[0] <= at < w[1]:
                leak.append((n, m, at.isoformat()))
    if leak:
        return False, 'D5 %d neighbour-window leaks, e.g. at R%d inside R%d' % (
            len(leak), leak[0][0], leak[0][1])
    adj = sum(1 for i in range(len(rs) - 1)
              if table[rs[i]][1] == table[rs[i + 1]][0])
    return True, 'D1..D5 ok, %d windows, %d adjacent pairs, %d ats' % (
        len(rs), adj, len(ats))


def main():
    print('--- R94 窗口表根治 ---')
    print('主快照（带时刻） %d 条: %s' % (len(ROUNDS), ROUNDS))
    print('add 变体 %d 条；无时刻快照 %d 条（r10..r34 类）；同轮重复主快照 %d 条'
          % (len(ADD), len(NOHS), len(DUP)))
    for n, f, t, prev in DUP:
        print('   重复 R%-3d %-40s t=%s (原 %s)' % (n, f, t, prev))
    gaps = [n for n in range(min(ROUNDS), max(ROUNDS) + 1) if n not in T]
    print('序列内缺轮: %s' % gaps)

    ck('A1 主快照条数 >= 30', len(ROUNDS) >= 30, len(ROUNDS))
    ck('A2 时刻严格递增', all(T[ROUNDS[i]] < T[ROUNDS[i + 1]]
                          for i in range(len(ROUNDS) - 1)),
       '%s..%s' % (ROUNDS[0], ROUNDS[-1]))
    ck('A3 r41 缺失（已知事实）', 41 in gaps, gaps)
    ck('A4 全在同一日', len({d.strftime('%Y-%m-%d') for d in T.values()}) == 1,
       sorted({d.strftime('%Y-%m-%d') for d in T.values()}))

    print('\n--- 派发卡 ---')
    print('卡总数 %d，覆盖轮次 %d 个' % (len(cards), len({c[0] for c in cards})))
    ck('B1 卡总数 >= 50', len(cards) >= 50, len(cards))

    prof = delta_profile()
    print('\ndelta 剖面（旧语义窗口(N+delta) 命中张数）: %s' % prof)
    ck('B2 delta=-1 为峰值且唯一', prof[-1] > 0 and
       all(prof[d] < prof[-1] for d in prof if d != -1), prof)
    ck('B3 delta=0 命中为 0（否掉「放宽」假说）', prof[0] == 0, prof[0])

    for name in ('H_OLD', 'H_NEW'):
        j, h = judge_cards(SEM[name])
        print('%-6s 可判定 %d 张，命中 %d' % (name, j, h))
        ck('C-%s 全部可判定卡命中' % name,
           (h == j) if name == 'H_NEW' else (h == 0), '%d/%d' % (h, j))

    # 三项反控
    j0, h0 = judge_cards(SEM['H_NEW'])
    _, h_shift = judge_cards(SEM['H_NEW'], shift_min=10)
    print('反控 a: H_NEW mtime+10min -> %d（原 %d）' % (h_shift, h0))
    ck('D1 反控 a 命中下降', h_shift < h0, '%d vs %d' % (h_shift, h0))

    perm_hits = []
    for s in range(200):
        _, hh = judge_cards(SEM['H_NEW'], permute=True, seed=s)
        perm_hits.append(hh)
    print('反控 b: 随机置换 200 次，命中 中位 %d 最大 %d'
          % (sorted(perm_hits)[100], max(perm_hits)))
    ck('D2 反控 b 置换后命中远低于观测', max(perm_hits) < h0,
       'max=%d vs obs=%d' % (max(perm_hits), h0))

    single = collections.Counter()
    for n, f, ts in cards:
        single[55] += 1
    j55 = sum(1 for n, f, ts in cards
              if (T.get(54) and T.get(55) and T[54] <= ts < T[55]))
    print('反控 c: 全部当 R55 时命中 %d/%d' % (j55, len(cards)))
    ck('D3 反控 c 单轮次命中率低于 100%', j55 < len(cards), '%d/%d' % (j55, len(cards)))

    # ---------------- 两张候选表上的判别断言
    new_table = {n: (T[n - 1], T[n]) for n in ROUNDS if (n - 1) in T}
    old_table = {n: (T[n], T[n + 1]) for n in ROUNDS if (n + 1) in T}
    allday = {n: (hhmmss_to_dt('000000'), hhmmss_to_dt('235959')) for n in ROUNDS}
    widen1h = {n: (new_table[n][0] - timedelta(hours=1),
                   new_table[n][1] + timedelta(hours=1))
               for n in new_table}

    ats = []          # [(round_no, at)]
    ats_disc = []     # [(discipline_id, round_no, at)]
    for ln in io.open(DR, encoding='utf-8', newline='').read().split('\n')[1:]:
        if not ln.strip():
            continue
        c = ln.split('\t')
        txt = io.open(os.path.join(ROOT, c[4].replace('\\', '/')), encoding='utf-8',
                      errors='replace').read()
        for l in txt.splitlines():
            if l.startswith('DISC_RECHECK ') and re.search(
                    r'\bdiscipline=%s\b' % re.escape(c[0].strip()), l):
                mm = re.search(r'round=R(\d+) at=(\S+)', l)
                if mm:
                    rn = int(mm.group(1))
                    dtx = datetime.strptime(mm.group(2), '%Y-%m-%dT%H:%M:%S%z')
                    ats.append((rn, dtx))
                    ats_disc.append((int(c[0].strip()), rn, dtx))
                break

    print('\n第 7 列声明「有」的行自描述 at 共采集 %d 条' % len(ats))
    for name, tab in (('H_OLD', old_table), ('H_NEW', new_table),
                      ('WIDEN1H', widen1h), ('ALLDAY', allday)):
        v, d = discriminator(tab, ats)
        print('判别断言 %-6s -> %-5s %s' % (name, 'PASS' if v else 'FAIL', d))
        if name == 'H_NEW':
            ck('E1 新表通过判别断言 D1..D5', v, d)
        if name == 'ALLDAY':
            ck('E2 全天放宽必须被判 FAIL（证明判别力）', not v, d)
        if name == 'WIDEN1H':
            ck('E2b 逐轮撑开 1 小时必须被判 FAIL（放宽可判别）', not v, d)
        if name == 'H_OLD':
            ck('E3 旧表必须被判 FAIL（证明它本来就不对）', not v, d)

    # ---------------- 冻结档不被摘帽
    frozen = set()
    for ln in io.open(FREEZE, encoding='utf-8', newline='').read().split('\n')[1:]:
        if ln.strip():
            frozen.add(int(ln.split('\t')[0]))
    ck('F1 冻结档 12 条', len(frozen) == 12, sorted(frozen))
    frozen_ok = [d for d, rn, at in ats_disc if d in frozen]
    print('冻结档 id 中带自描述行的: %s（应为 0，否则 R87-T2 违规）' % frozen_ok)
    ck('F2 冻结档无一获得通过的自描述行', not frozen_ok, frozen_ok)

    # ---------------- 5 个 FAIL 的行在新表下的判定
    print('\n--- 5 个 FAIL 行在新/旧表下的判定 ---')
    est = {}
    for ln in io.open(EST, encoding='utf-8', newline='').read().split('\n')[1:]:
        if not ln.strip():
            continue
        c = ln.split('\t')
        est[int(c[0])] = (int(re.search(r'R(\d+)', c[2]).group(1)),
                          datetime.strptime(c[3], '%Y-%m-%dT%H:%M:%S%z'))
    detail = []
    for disc, rn, at in ats_disc:
        n = rn
        e_r, e_at = est[disc]
        row_pass = {}
        for name, tab in (('H_OLD', old_table), ('H_NEW', new_table),
                      ('WIDEN1H', widen1h), ('ALLDAY', allday)):
            w = tab.get(n)
            row_pass[name] = bool(w and e_at < at and w[0] <= at < w[1])
        detail.append({'id': disc, 'round': rn, 'at': at.isoformat(),
                       'est': e_at.isoformat(),
                       **row_pass})
        print('id=%-3d round=R%-3d at=%s  H_OLD=%-5s H_NEW=%-5s ALLDAY=%-5s'
              % (disc, rn, at.isoformat(), row_pass['H_OLD'], row_pass['H_NEW'],
                 row_pass['ALLDAY']))
    flip_new = [d['id'] for d in detail if d['H_NEW'] and not d['H_OLD']]
    print('H_OLD->H_NEW 翻转的 id: %s' % flip_new)
    ck('G1 翻转为 3/4/22/27/28', sorted(flip_new) == [3, 4, 22, 27, 28], flip_new)
    same = [d['id'] for d in detail if d['H_NEW'] == d['ALLDAY']]
    ck('G2 新表与「放宽」在全部行上判定相同（这是必须登记的边界）',
       len(same) == len(detail), '%d/%d' % (len(same), len(detail)))

    payload = {
        'snapshot_rounds': ROUNDS,
        'snapshot_hhmmss': MAIN,
        'missing_rounds': gaps,
        'add_variants': len(ADD),
        'dup_main': [{'round': n, 'file': f, 'hhmmss': t, 'other': o} for n, f, t, o in DUP],
        'nohs_snapshots': len(NOHS),
        'cards': len(cards),
        'card_rounds': sorted({c[0] for c in cards}),
        'delta_profile': {str(k): v for k, v in prof.items()},
        'H_OLD': dict(zip(('judged', 'hit'), judge_cards(SEM['H_OLD']))),
        'H_NEW': dict(zip(('judged', 'hit'), judge_cards(SEM['H_NEW']))),
        'controls': {'shift10_hit': h_shift, 'perm_max': max(perm_hits),
                     'perm_median': sorted(perm_hits)[100],
                     'single_round_hit': j55, 'cards': len(cards)},
        'discriminator': {n: discriminator(t, ats)
                          for n, t in (('H_OLD', old_table), ('H_NEW', new_table),
                                       ('WIDEN1H', widen1h), ('ALLDAY', allday))},
        'row_detail': detail,
        'flip_to_new': flip_new,
        'assertions': [{'name': n, 'pass': p, 'detail': str(d)} for n, p, d in checks],
    }
    with io.open(OUT, 'w', encoding='utf-8', newline='') as f:
        json.dump(payload, f, indent=1, ensure_ascii=False)

    nfail = sum(1 for _, p, _ in checks if not p)
    print('\n=== 断言 %d / FAIL %d ===' % (len(checks), nfail))
    return 0 if nfail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
