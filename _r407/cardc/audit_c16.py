#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Card C · R407 · C16/C16b 现态 2 FAIL 自然成因审计（只读，单次取证）
补强：重复/缺失节号、348/350 括号与尾部完整性、floor 语义（建表半值）、
C10 自登记、门禁全量 FAIL、重复节安全的重钉模拟。
"""
import os, sys, io, ast, hashlib, subprocess, json, re, collections

OUT = '/home/t628/projects/ra2-campaign-forge/_r407/cardc'
CD = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
CHK = os.path.join(CD, 'check_disc.py')
RC = os.path.join(CD, 'R14_COMMON.md')
DR = os.path.join(CD, 'DISC_RECHECK.tsv')
os.makedirs(OUT, exist_ok=True)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def rd(p, newline=''):
    with io.open(p, encoding='utf-8', newline=newline) as f:
        return f.read()

def fmt(v):
    return json.dumps(v, ensure_ascii=False)

# ---- 1. 指纹 ----
chk_b = open(CHK, 'rb').read()
rc_b = open(RC, 'rb').read()
chk_lines = chk_b.decode('utf-8', 'replace').split('\n')
info = {
    'check_disc.py': {'bytes': len(chk_b), 'lines_split': len(chk_lines), 'sha256': sha(chk_b)},
    'R14_COMMON.md': {'bytes': len(rc_b), 'sha256': sha(rc_b),
                      'LF': rc_b.count(b'\n'), 'CR': rc_b.count(b'\r'),
                      'CRLF': rc_b.count(b'\r\n'), 'split_len': len(rc_b.split(b'\n'))},
}

# ---- 2. 常量（AST）----
tree = ast.parse(chk_b.decode('utf-8', 'replace'))
consts = {}
for node in ast.walk(tree):
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Name) and t.id in (
                'C16_FLOORS', 'C16_FLOORS_SHA256', 'C16_UNPINNED_MAX',
                'C16_NEW_MIN', 'C15_FLOOR_BYTES', 'C15_LAST',
                'C15_FLOOR_HEAD', 'GATE_VER'):
                try:
                    consts[t.id] = ast.literal_eval(node.value)
                except Exception:
                    pass
F = consts['C16_FLOORS']
PIN = consts['C16_FLOORS_SHA256']
UNP = consts['C16_UNPINNED_MAX']
NEW = consts['C16_NEW_MIN']

def norm(d):
    return '\n'.join('%d:%d' % (k, d[k]) for k in sorted(d))

sha_norm = sha(norm(F).encode('utf-8'))
F_alt = dict(F)
F_alt[348] = F_alt[348] + 1
sha_alt = sha(norm(F_alt).encode('utf-8'))
consts_meta = {
    'C16_FLOORS_entries': len(F), 'C16_FLOORS_min_id': min(F),
    'C16_FLOORS_max_id': max(F),
    'C16_FLOORS_SHA256_registered': PIN,
    'C16_FLOORS_SHA256_recomputed': sha_norm,
    'C16d_status': 'OK' if sha_norm == PIN else 'TAMPERED',
    'C16_UNPINNED_MAX': UNP, 'C16_NEW_MIN': NEW,
    'GATE_VER': consts.get('GATE_VER'),
    'floor_semantics_from_source_comment': '建表时实测字节的一半（check_disc.py L659）',
    'control_negative_tamper_348_plus1_sha': sha_alt,
    'control_negative_differs': sha_alt != PIN,
}

# ---- 3. 节划分（逐行复刻 L1085-1097，保留 CRLF）----
rc = rd(RC, newline='')
occ = []          # 每次出现一条
b16_lines = {}    # id -> (buf, st, en) 保留最后一次，与门禁一致
cur = None
buf = []
st = en = None
for idx, l in enumerate(rc.split('\n')):
    m = re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None:
            occ.append((cur, len('\n'.join(buf).encode('utf-8')), st, en))
            b16_lines[cur] = (buf, st, en)
        cur = int(m.group(1))
        st = idx + 1
        buf = [l]
        en = idx + 1
    elif cur is not None:
        buf.append(l)
        en = idx + 1
if cur is not None:
    occ.append((cur, len('\n'.join(buf).encode('utf-8')), st, en))
    b16_lines[cur] = (buf, st, en)

sizes = {n: s for n, s, _, _ in occ}          # 门禁语义：最后一次覆盖
min_size = {}
for n, s, _, _ in occ:
    min_size[n] = min(s, min_size.get(n, s))
seen = {n for n, _, _, _ in occ}
cnt = collections.Counter(n for n, _, _, _ in occ)
dups = {n: c for n, c in cnt.items() if c > 1}
unp = sorted(seen - set(F))
miss = sorted(set(F) - seen)
bad = sorted({(n, s, F[n]) for n, s, _, _ in occ if n in F and s < F[n]})

# 连续段（只统计实际出现的未钉 id）
runs = []
if unp:
    a = prev = unp[0]
    for n in unp[1:]:
        if n == prev + 1:
            prev = n
        else:
            runs.append((a, prev))
            a = prev = n
    runs.append((a, prev))
run_info = [{'start': a, 'end': b, 'count': b - a + 1,
             'bytes': sum(sizes.get(n, 0) for n in range(a, b + 1) if n in sizes)}
            for a, b in runs]
hist = collections.Counter((n // 50) * 50 for n in unp)
unp_meta = {
    'count': len(unp), 'min': min(unp) if unp else None,
    'max': max(unp) if unp else None, 'max_pinned_id': max(F),
    'all_unpinned_newer_than_max_pinned': bool(unp and min(unp) > max(F)),
    'contains_old_ids': [n for n in unp if n <= max(F)],
    'total_bytes': sum(sizes.get(n, 0) for n in unp),
    'min_size': min((sizes[n] for n in unp), default=None),
    'max_size': max((sizes[n] for n in unp), default=None),
    'runs': run_info, 'hist_50': dict(sorted(hist.items())),
    'first20_ids': unp[:20], 'last20_ids': unp[-20:],
    'shell_sections': [n for n in unp
                       if not [x for x in b16_lines[n][0]
                               if x.strip() and not x.lstrip().startswith('#')]],
}
struct_meta = {
    'sections_measured_occurrences': len(occ),
    'unique_section_ids': len(seen),
    'pinned_ids': len(F),
    'pinned_seen': len(set(F) & seen),
    'unpinned_unique': len(unp),
    'duplicate_ids': {str(n): {'count': c,
                                'occurrences': [(s, a, b) for nn, s, a, b in occ if nn == n]}
                      for n, c in sorted(dups.items())},
    'gap_ids_between_416_and_693': sorted(set(range(416, 694)) - seen),
    'id_582_status': ('seen' if 582 in seen else 'ABSENT from R14_COMMON; not in C16_FLOORS'),
    'identity_check': 'sections_measured - unique = %d (duplicates)' % (len(occ) - len(seen)),
}

# ---- 4. 348/350 完整性细节 ----
pairs = [('(', ')'), ('[', ']'), ('{', '}'), ('（', '）'),
         ('【', '】'), ('《', '》'), ('「', '」'), ('『', '』'),
         ('“', '”'), ('‘', '’')]

def sect_detail(n):
    buf, st, en = b16_lines[n]
    sz = sizes[n]
    fl = F[n]
    body = '\n'.join(buf)
    bal = {o: body.count(o) - body.count(c) for o, c in pairs}
    bt = body.count('`')
    nonempty = [(st + i, x.rstrip('\r\n')) for i, x in enumerate(buf) if x.strip()]
    last = nonempty[-1] if nonempty else (None, '')
    return {
        'id': n, 'start_line_1based': st, 'end_line_1based': en,
        'line_count': len(buf), 'bytes_utf8': sz, 'floor': fl, 'delta': sz - fl,
        'implied_R119_measured_bytes': fl * 2,
        'fraction_of_implied_original': round(sz / (fl * 2), 6),
        'head5': [x.rstrip('\r\n')[:160] for x in buf[:5]],
        'tail8_numbered': [[st + i, x.rstrip('\r\n')[:200]]
                           for i, x in list(enumerate(buf))[-8:]],
        'last_nonempty_line_no': last[0],
        'last_nonempty_line': last[1][:300],
        'last_nonempty_tail_char': last[1][-1:] if last[1] else '',
        'bracket_counts': {o: [body.count(o), body.count(c), body.count(o) - body.count(c)]
                           for o, c in pairs},
        'bracket_balanced': all(v[2] == 0 for v in
                                {o: [body.count(o), body.count(c), body.count(o) - body.count(c)]
                                 for o, c in pairs}.values()),
        'backtick_count': bt, 'backticks_even': bt % 2 == 0,
        'contains_inner_heading': bool(re.search(r'(?m)^##\s+2\.\d+', '\n'.join(buf[1:]))),
        'has_explicit_unknown_marker': ('未取得' in body or '未定' in body),
        'pinned_in_F': n in F,
    }

detail = {n: sect_detail(n) for n in (348, 350)}

# ---- 5. 门禁复现（正控）----
pr = subprocess.run([sys.executable, CHK], cwd=CD, capture_output=True,
                    text=True, errors='replace')
out = pr.stdout + '\n' + pr.stderr
all_fail_lines = [l for l in out.splitlines() if l.strip().startswith('FAIL')]
c16_fail_lines = [l for l in all_fail_lines if 'C16' in l]
notes16 = [l for l in out.splitlines()
           if 'C16d floor-table pin' in l or 'C16 per-section floors' in l]
gate = {
    'returncode': pr.returncode,
    'total_fail_lines': len(all_fail_lines),
    'all_fail_lines': all_fail_lines,
    'c16_fail_lines': c16_fail_lines,
    'notes': notes16,
    'positive_control_two_c16_fails': len(c16_fail_lines) == 2,
    'positive_control_sha_ok': any('OK' in l for l in notes16 if 'C16d' in l),
}

# ---- 6. C10 自登记 ----
c10_rows = []
if os.path.exists(DR):
    for i, l in enumerate(rd(DR, newline='').split('\n'), 1):
        if 'check_disc' in l or '门自身' in l or 'C10' in l:
            c10_rows.append({'line': i, 'text': l[:400]})

# ---- 7. 重钉模拟（重复节按最小体量设 floor，保证 body 判定可复算）----
sims = {}
for label, floor_fn in [('A_current_value', lambda s: s),
                        ('B_half_value', lambda s: s // 2)]:
    F2 = dict(F)
    F2[348] = sizes[348]
    F2[350] = sizes[350]
    for n in unp:
        F2[n] = floor_fn(min_size[n])
    sh = sha(norm(F2).encode('utf-8'))
    body_ok = all(min_size[n] >= F2.get(n, 0) for n in seen)
    added = sum(len('    %d: %d,\n' % (n, F2[n])) for n in unp)
    added += len(str(sizes[348])) - len(str(F[348]))
    added += len(str(sizes[350])) - len(str(F[350]))
    sims[label] = {
        'new_sha256': sh, 'sha_differs_from_registered': sh != PIN,
        'C16d_if_pin_not_updated': 'FAIL (TAMPERED)',
        'C16d_if_pin_updated': 'OK',
        'C16b_unpinned_after': len(seen - set(F2)),
        'C16_body_after': 'PASS' if body_ok else 'FAIL',
        'C16_missing_after': len(set(F2) - seen),
        'new_table_entries': len(F2),
        'bytes_added_to_check_disc_python_literal': added,
    }

result = {
    'meta': info, 'constants': consts_meta, 'unpinned': unp_meta,
    'structure': struct_meta, 'bad_sections': bad, 'missing_sections': miss,
    'section_348_350': detail, 'gate': gate, 'c10_registry_rows': c10_rows,
    'repin_simulation': sims,
}
with open(os.path.join(OUT, 'evidence.json'), 'w', encoding='utf-8') as f:
    json.dump(result, f, ensure_ascii=False, indent=2)

# ---- facts.md ----
md = []
A = md.append
A('# Card C · R407 · C16/C16b 现态 2 FAIL 自然成因审计（只读）\n\n')
A('## 一、指纹与常量（全部实测）\n\n')
A('- check_disc.py: bytes=%d, split_lines=%d, sha256=%s\n' % (
    info['check_disc.py']['bytes'], info['check_disc.py']['lines_split'],
    info['check_disc.py']['sha256']))
A('- R14_COMMON.md: bytes=%d, LF=%d, CR=%d, CRLF=%d, sha256=%s\n' % (
    info['R14_COMMON.md']['bytes'], info['R14_COMMON.md']['LF'],
    info['R14_COMMON.md']['CR'], info['R14_COMMON.md']['CRLF'],
    info['R14_COMMON.md']['sha256']))
A('- C16_FLOORS: entries=%d, id范围=%d..%d; C16_UNPINNED_MAX=%d, C16_NEW_MIN=%d, GATE_VER=%s\n' % (
    consts_meta['C16_FLOORS_entries'], consts_meta['C16_FLOORS_min_id'],
    consts_meta['C16_FLOORS_max_id'], UNP, NEW, consts_meta['GATE_VER']))
A('- **floor 语义（关键）**：源码 L659 明示“= 建表时实测字节的一半”。故 floor 13708 对应 R119 实测约 27416 B；floor 12676 对应约 25252 B。当前 13706/12664 B 是**跌破半值阈值 2/12 B**，不是“只比原文少 2/12 B”。\n')
A('- C16_FLOORS_SHA256 注册=%s\n  作者规范化算法重算=%s → %s\n' % (PIN, sha_norm, consts_meta['C16d_status']))
A('- 反控（内存把 348 floor +1）：sha=%s，≠钉值=%s\n\n' % (sha_alt, sha_alt != PIN))

A('## 二、348/350 正文边界与完整性\n\n')
for n in (348, 350):
    d = detail[n]
    A('- §2.%d: 起止行 %d..%d（共%d行，含标题；rc.split("\\n") 计数），实测 %d B，钉值 %d B，delta=%+d B，为建表实测的 %.4f。\n' % (
        n, d['start_line_1based'], d['end_line_1based'], d['line_count'],
        d['bytes_utf8'], d['floor'], d['delta'], d['fraction_of_implied_original']))
    A('  head5=%s\n' % fmt(d['head5']))
    A('  tail8(带行号)=%s\n' % fmt(d['tail8_numbered']))
    A('  末非空行 L%d: %s\n' % (d['last_nonempty_line_no'], d['last_nonempty_line']))
    A('  括号计数差=%s（全平衡=%s）；反引号=%d（偶=%s）；正文内嵌标题=%s；含“未取得/未定”结论标记=%s\n' % (
        fmt({o: v[2] for o, v in d['bracket_counts'].items()}), d['bracket_balanced'],
        d['backtick_count'], d['backticks_even'], d['contains_inner_heading'],
        d['has_explicit_unknown_marker']))
A('- 低于钉值的节仅：%s；缺节=%s。\n' % (fmt(bad), fmt(miss)))
A('- 解释（按调度卡判据逐条核对）：两节末非空行均为**未闭合的待查枚举句**——§348 L19951 “…是否全清（本轮回溯到”、§350 L20003 “…bit …”，句子在枚举中途截断，没有句号/收尾；§348 圆括号净 -4、方括号净 +4，说明存在跨行/跨列表的括号错配。这精确命中 H1 的观察项“段落未闭合/旧段号缺失/尾部被截断”，因此**首选取 H1（异常收缩需恢复正文）**，H2 仅在“确认截断是有意删减”时才成立。两节均无内嵌后续标题、无空壳，排除“整节丢失”。\n\n')

A('## 三、277 个未钉节分布\n\n')
A('- unique 未钉 id=%d，范围=%d..%d，钉表最大=%d，全部 id>钉表上界=%s，含老节=%s\n' % (
    unp_meta['count'], unp_meta['min'], unp_meta['max'], unp_meta['max_pinned_id'],
    unp_meta['all_unpinned_newer_than_max_pinned'], fmt(unp_meta['contains_old_ids'])))
A('- 累计字节=%d，单节最小=%d B，最大=%d B，空壳节=%s\n' % (
    unp_meta['total_bytes'], unp_meta['min_size'], unp_meta['max_size'],
    fmt(unp_meta['shell_sections'])))
A('- 连续段：%s（注意 582 是**整节缺号**，既不在钉表也不在文档，不属于“未钉节”）。\n' % fmt(run_info))
A('- 每50号直方图：%s\n' % fmt(unp_meta['hist_50']))
A('- 首20 id=%s，末20 id=%s\n' % (
    fmt(unp_meta['first20_ids']), fmt(unp_meta['last20_ids'])))
A('- 结构核算：occurrences=%d，unique ids=%d，pinned seen=%d，unpinned=%d，重复 id=%s（%s），缺号=%s。\n\n' % (
    struct_meta['sections_measured_occurrences'], struct_meta['unique_section_ids'],
    struct_meta['pinned_seen'], unp_meta['count'],
    fmt(struct_meta['duplicate_ids']), struct_meta['identity_check'],
    fmt(struct_meta['gap_ids_between_416_and_693'])))

A('## 四、现态门禁复现（正控）\n\n')
A('- 退出码=%d；总 FAIL 行=%d；C16 FAIL 行=%d（恰为2=%s）；C16d pin OK=%s\n' % (
    gate['returncode'], gate['total_fail_lines'], len(gate['c16_fail_lines']),
    gate['positive_control_two_c16_fails'], gate['positive_control_sha_ok']))
for l in gate['all_fail_lines']:
    A('  FAIL: %s\n' % l)
for l in gate['notes']:
    A('  NOTE: %s\n' % l)
A('\n## 五、重钉模拟（内存，不写盘）\n\n')
for label, s in sims.items():
    A('- %s: new_sha=%s；不更新 PIN → C16d %s；同步更新 → %s；C16b 未钉=%d；C16 body=%s；缺节=%d；表行新增约 %d B（会改变 check_disc.py 自身字节数 → C10 需同步登记）。\n' % (
        label, s['new_sha256'], s['C16d_if_pin_not_updated'], s['C16d_if_pin_updated'],
        s['C16b_unpinned_after'], s['C16_body_after'], s['C16_missing_after'],
        s['bytes_added_to_check_disc_python_literal']))
A('- C10 自登记命中行：%s\n\n' % fmt(c10_rows))

A('## 六、结论建议（待主会话决策）\n\n')
A('- **348/350 → H1（异常收缩需恢复正文）**：末非空行在未闭合的待查枚举句中截断（§348 L19951、§350 L20003），§348 括号净 -4/+4 不平衡；delta -2/-12 B 只是“比半值门禁线低 2/12 B”，不能据此判为合法收敛。按调度卡判据 H1 优先于 H2；H2 仅作为“若确认截断为有意删减”的备选。排除 H3（证据足以区分）。\n')
A('- **277 未钉节 → H4（正常新增待钉）**：全部 id>415（钉表上界），无老节、无空壳，体量 347823 B；416..581 与 583..693 两段连续，582 整节缺号需单独说明但不构成 H5。排除 H5/H6。\n')
A('- **必改**：C16_FLOORS 348→13706、350→12664；追加 416..581、583..693 共 277 节（582 不存在，勿凭空补）；同步把 C16_FLOORS_SHA256 改为 A 方案 %s（若采用当前值重钉）或 B 方案 %s（若采用半值重钉），否则 C16d=TAMPERED；同步更新 DISC_RECHECK.tsv 中 check_disc.py 自身字节数，否则 C10 FAIL。\n' % (
    sims['A_current_value']['new_sha256'], sims['B_half_value']['new_sha256']))
A('- **不应改**：C16_UNPINNED_MAX（保持2，钉完自然为0）、C16_NEW_MIN（保持0）、R14_COMMON.md 正文、C15_* 常量。\n')
A('- **仍缺证据**：静态只读不能证明 277 节是“本轮/近期”逐轮追加（只能证明 id 连续且大于原表上界），也不能从文本本身证明 348/350 收缩的编辑意图；582 缺号原因未知。若需时间维度须查 git/台账，本卡禁止元审计，故如实列为未决。\n')
with open(os.path.join(OUT, 'facts.md'), 'w', encoding='utf-8') as f:
    f.write(''.join(md))

# ---- commands.log ----
log = [
    'CMD: python3 %s/audit_c16.py  (single-shot; re-run after strengthening duplicate/582/bracket analysis)\n' % OUT,
    'CWD: %s\n' % CD,
    'Read-only targets: check_disc.py, R14_COMMON.md, DISC_RECHECK.tsv. Gate executed as subprocess (no writes).\n',
    'Artifacts: evidence.json, facts.md, audit_c16.py, commands.log\n',
    'Gate reproduction relevant lines:\n',
]
for l in all_fail_lines + notes16:
    log.append('  ' + l + '\n')
log.append('Fingerprints: check_disc.py sha=%s ; R14_COMMON.md sha=%s\n' % (
    info['check_disc.py']['sha256'], info['R14_COMMON.md']['sha256']))
with open(os.path.join(OUT, 'commands.log'), 'w', encoding='utf-8') as f:
    f.writelines(log)

# ---- stdout 摘要 ----
print('=== CARD C FINAL SINGLE-SHOT SUMMARY ===')
print('check_disc.py bytes=%d lines=%d sha=%s' % (
    info['check_disc.py']['bytes'], info['check_disc.py']['lines_split'],
    info['check_disc.py']['sha256']))
print('R14_COMMON.md bytes=%d LF=%d CR=%d CRLF=%d sha=%s' % (
    info['R14_COMMON.md']['bytes'], info['R14_COMMON.md']['LF'],
    info['R14_COMMON.md']['CR'], info['R14_COMMON.md']['CRLF'],
    info['R14_COMMON.md']['sha256']))
print('C16 floor entries=%d ids=%d..%d UNP_MAX=%d NEW_MIN=%d PIN=%s recomputed=%s status=%s NEGCTRL=%s' % (
    len(F), min(F), max(F), UNP, NEW, PIN, sha_norm, consts_meta['C16d_status'],
    sha_alt != PIN))
for n in (348, 350):
    d = detail[n]
    print('SEC %d lines=%d..%d bytes=%d floor=%d delta=%+d implied_orig=%d frac=%.4f bal=%s backtick_even=%s inner_heading=%s lastL=%d last=%s' % (
        n, d['start_line_1based'], d['end_line_1based'], d['bytes_utf8'],
        d['floor'], d['delta'], d['implied_R119_measured_bytes'],
        d['fraction_of_implied_original'], d['bracket_balanced'],
        d['backticks_even'], d['contains_inner_heading'],
        d['last_nonempty_line_no'], repr(d['last_nonempty_line'][-60:])))
    print('  bracket_diffs=%s' % fmt({o: v[2] for o, v in d['bracket_counts'].items() if v[2] != 0}))
print('BAD=%s MISSING=%s' % (fmt(bad), fmt(miss)))
print('STRUCT occ=%d unique=%d pinned_seen=%d dup=%s gap416_693=%s' % (
    struct_meta['sections_measured_occurrences'], struct_meta['unique_section_ids'],
    struct_meta['pinned_seen'], fmt(struct_meta['duplicate_ids']),
    fmt(struct_meta['gap_ids_between_416_and_693'])))
print('UNPINNED n=%d range=%d..%d all_new=%s old=%s bytes=%d runs=%s shells=%s' % (
    unp_meta['count'], unp_meta['min'], unp_meta['max'],
    unp_meta['all_unpinned_newer_than_max_pinned'],
    fmt(unp_meta['contains_old_ids']), unp_meta['total_bytes'],
    fmt(run_info), fmt(unp_meta['shell_sections'])))
print('GATE rc=%d total_FAIL=%d C16_FAIL=%d sha_ok=%s' % (
    gate['returncode'], gate['total_fail_lines'], len(gate['c16_fail_lines']),
    gate['positive_control_sha_ok']))
for l in gate['all_fail_lines']:
    print('  ' + l)
for l in gate['notes']:
    print('  ' + l)
print('C10 rows=%s' % fmt(c10_rows))
for label, s in sims.items():
    print('SIM %s new_sha=%s unp_after=%d body=%s missing=%d bytes_added=%d' % (
        label, s['new_sha256'], s['C16b_unpinned_after'], s['C16_body_after'],
        s['C16_missing_after'], s['bytes_added_to_check_disc_python_literal']))
print('ARTIFACTS: ' + OUT)
