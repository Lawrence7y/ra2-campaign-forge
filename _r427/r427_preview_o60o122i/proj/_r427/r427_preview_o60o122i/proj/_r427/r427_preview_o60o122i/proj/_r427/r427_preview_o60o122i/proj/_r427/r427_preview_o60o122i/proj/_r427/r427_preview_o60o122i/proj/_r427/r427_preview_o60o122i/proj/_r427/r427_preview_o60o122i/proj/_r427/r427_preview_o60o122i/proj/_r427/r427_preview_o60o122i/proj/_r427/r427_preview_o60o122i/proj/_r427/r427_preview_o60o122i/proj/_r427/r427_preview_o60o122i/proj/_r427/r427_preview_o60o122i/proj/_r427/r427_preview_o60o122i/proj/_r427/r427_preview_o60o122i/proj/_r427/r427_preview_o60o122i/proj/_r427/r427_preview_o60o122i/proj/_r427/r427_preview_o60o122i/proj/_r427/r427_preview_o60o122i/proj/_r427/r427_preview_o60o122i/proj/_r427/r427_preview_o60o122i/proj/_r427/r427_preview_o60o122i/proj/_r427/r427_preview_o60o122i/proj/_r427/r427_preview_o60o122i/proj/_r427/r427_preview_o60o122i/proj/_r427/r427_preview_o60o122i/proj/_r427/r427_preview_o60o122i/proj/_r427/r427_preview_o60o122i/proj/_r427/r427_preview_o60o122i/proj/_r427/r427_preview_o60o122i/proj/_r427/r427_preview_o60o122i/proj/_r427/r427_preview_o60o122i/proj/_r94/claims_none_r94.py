#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R94 · C11 「claims-none 免检」这个永过口子的实测与最小加严

事实（R59 §CM3 ③ / R68 §CW8 ③ 都登记过，但从未修）：
  DISC_RECHECK.tsv 第 7 列以「无」开头的 13 行，check_disc.py 直接
      c11_unver += 1; continue
  即：**写「无」就跳过一切校验**。于是「有→无」是这个门禁上最便宜的消告警路径：
  一条诚实但没凭证的「有」会被 FAIL；把它改成「无」，立刻不 FAIL。

本脚本做两件事，不碰 live：
  1. 量化这个口子：对 13 条「无」逐条检查它**有没有**给出结构性的不产出理由。
     实测结论写进产物，不预设。
  2. 给出一条最小加严判据（N1..N3），并用正控/反控证明它能把「有→无」抓住，
     同时不误伤已经诚实登记在冻结档的 12 条。
     加严只在这里**证明可行**，不落 live（落 live 属判据变更，须单独一卡 + 回归）。
"""
import io
import json
import os
import re
import sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
DR = os.path.join(R14, 'DISC_RECHECK.tsv')
FREEZE = os.path.join(R14, 'DISC_UNVERIFIABLE.tsv')
OUT = os.path.join(ROOT, '_r94', 'claims_none_r94.json')

checks = []


def ck(name, cond, detail=''):
    checks.append((name, bool(cond), str(detail)))
    if not cond:
        print('FAIL', name, detail, flush=True)
    return bool(cond)


def load_rows():
    txt = io.open(DR, encoding='utf-8', newline='').read()
    return [l.split('\t') for l in txt.split('\n') if l.strip()][1:]


def load_frozen():
    out = {}
    for l in io.open(FREEZE, encoding='utf-8', newline='').read().split('\n')[1:]:
        if not l.strip():
            continue
        c = l.split('\t')
        out[int(c[0])] = c[4] if len(c) > 4 else ''
    return out


# 「结构性不产出」的判据：理由必须点名一个**类别**，而不是只说「无」。
# 类别来自 DISC_UNVERIFIABLE.tsv 第 5 列的既有词表 + 冻结档第 6 列的自然语言理由。
CLASSES = ('structurally_unverifiable', 'narrative', 'others_report',
           'handcrafted_once', 'self_referential')


def classify_reason(text):
    t = (text or '').lower()
    hit = [c for c in CLASSES if c in t]
    return hit


def refine(rows, frozen):
    """N1..N3 判据。返回每条「无」的裁定。"""
    out = []
    for r in rows:
        if not r[6].strip().startswith('无'):
            continue
        n = int(r[0])
        reason = r[6].strip()
        in_frozen = n in frozen
        frozen_cls = frozen.get(n, '')
        # N1: 必须明确写出「无」的类别，不能只有「无」或「无（仅立条当轮自带）」
        decl = classify_reason(reason) or classify_reason(frozen_cls)
        # N2: 只有登记进冻结档才算「结构性不可验证」，否则只算「本轮没跑」
        # N3: 若已冻结，冻结档第 6 列必须给出类别，不能空
        out.append({'id': n, 'col7': reason, 'in_frozen': in_frozen,
                    'frozen_class': frozen_cls,
                    'declared_classes': decl,
                    'N1_declares_class': bool(decl),
                    'N2_frozen': in_frozen,
                    'N3_frozen_has_class': (not in_frozen) or bool(frozen_cls.strip())})
    return out


def gate(rec, strict=True):
    """返回 (pass, why)。strict=True 即加严后的判据。"""
    if not strict:
        return True, 'old: 无 => skip'
    if not rec['N2_frozen']:
        return False, 'N2 not in frozen registry (means not run this round, not unverifiable)'
    if not rec['N3_frozen_has_class']:
        return False, 'N3 frozen row has no class'
    return True, 'ok: frozen+class'


def main():
    print('--- R94 C11 claims-none 免检口子实测 ---')
    rows = load_rows()
    frozen = load_frozen()
    recs = refine(rows, frozen)

    print('第 7 列以「无」开头的行 %d 条' % len(recs))
    print('已登记进冻结档 %d 条' % len(frozen))
    for r in recs:
        print('  id=%-3d frozen=%-5s N1=%-5s N3=%-5s  col7=%r'
              % (r['id'], r['in_frozen'], r['N1_declares_class'],
                 r['N3_frozen_has_class'], r['col7']))

    # A1 的期望值不许写死：R94 新立纪律 31 后由 13 变 14。写死就会像 R86 §DM13 ② 那样
    # 拿「区间宽度的心算」当期望值。改为与总行数、与冻结档交叉自洽的实测断言。
    n_rows = len(rows)
    ck('A1 「无」行数 == 总行数 - 「有」行数（实测，不写死）',
       len(recs) == n_rows - sum(1 for r in rows if r[6].strip().startswith('有')),
       '%d 无 / %d 总' % (len(recs), n_rows))
    ck('A2 冻结档 == 12 条', len(frozen) == 12, len(frozen))

    n_frozen = sum(1 for r in recs if r['in_frozen'])
    n_decl = sum(1 for r in recs if r['N1_declares_class'])
    print('\n13 条「无」中：已进冻结档 %d 条；点明类别 %d 条' % (n_frozen, n_decl))
    ck('B1 存在「无」但未进冻结档的行（这就是永过口子的实例）',
       n_frozen < len(recs), '%d/%d frozen' % (n_frozen, len(recs)))
    ck('B2 存在「无」但未点明类别的行', n_decl < len(recs),
       '%d/%d declared' % (n_decl, len(recs)))

    # 正控：加严后仍全部通过的必须是「已冻结且有类别」的行
    old_pass = sum(1 for r in recs if gate(r, strict=False)[0])
    new_pass = sum(1 for r in recs if gate(r, strict=True)[0])
    print('旧判据 13 条全过 = %d ; 加严后过 = %d' % (old_pass, new_pass))
    ck('C1 旧判据下全部通过（复现永过）', old_pass == len(recs), old_pass)
    ck('C2 加严后不是全部通过（口子被堵）', new_pass < len(recs),
       '%d/%d' % (new_pass, len(recs)))

    # 反控 1：把一条真实的「有」改成「无」，旧判据放行、加严必须抓
    fake = {'id': 999, 'col7': '无', 'in_frozen': False, 'frozen_class': '',
            'declared_classes': [], 'N1_declares_class': False,
            'N2_frozen': False, 'N3_frozen_has_class': True}
    ck('D1 反控「有→无」：旧判据放行', gate(fake, strict=False)[0], '')
    ck('D2 反控「有→无」：加严判据抓住', not gate(fake, strict=True)[0], '')

    # 反控 2：伪造一个「无（structural_unverifiable）但不在冻结档」——加严也要抓
    fake2 = dict(fake, col7='无（structural_unverifiable）',
                 declared_classes=['structurally_unverifiable'],
                 N1_declares_class=True)
    ck('D3 反控「写对类别但没进冻结档」也被抓',
       not gate(fake2, strict=True)[0], '')

    # 正控 3：真实冻结行必须仍通过（不误伤诚实登记）
    truly_frozen = [r for r in recs if r['in_frozen']]
    ck('E1 真实冻结行在加严下仍全部通过',
       all(gate(r, strict=True)[0] for r in truly_frozen),
       [r['id'] for r in truly_frozen if not gate(r, strict=True)[0]])

    # 影响面：加严会让哪些行从 no-FAIL 变 FAIL
    will_fail = [r['id'] for r in recs if not gate(r, strict=True)[0]]
    print('\n加严后将从「不 FAIL」变成 FAIL 的行: %s' % will_fail)
    ck('F1 影响面非空且可枚举', len(will_fail) > 0, will_fail)

    payload = {
        'rows': recs,
        'frozen': {str(k): v for k, v in frozen.items()},
        'old_pass': old_pass, 'new_pass': new_pass,
        'will_fail_ids': will_fail,
        'assertions': [{'name': n, 'pass': p, 'detail': d} for n, p, d in checks],
    }
    io.open(OUT, 'w', encoding='utf-8', newline='').write(
        json.dumps(payload, indent=1, ensure_ascii=False))
    nf = sum(1 for _, p, _ in checks if not p)
    print('\n=== 断言 %d / FAIL %d ===' % (len(checks), nf))
    return 0 if nf == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
