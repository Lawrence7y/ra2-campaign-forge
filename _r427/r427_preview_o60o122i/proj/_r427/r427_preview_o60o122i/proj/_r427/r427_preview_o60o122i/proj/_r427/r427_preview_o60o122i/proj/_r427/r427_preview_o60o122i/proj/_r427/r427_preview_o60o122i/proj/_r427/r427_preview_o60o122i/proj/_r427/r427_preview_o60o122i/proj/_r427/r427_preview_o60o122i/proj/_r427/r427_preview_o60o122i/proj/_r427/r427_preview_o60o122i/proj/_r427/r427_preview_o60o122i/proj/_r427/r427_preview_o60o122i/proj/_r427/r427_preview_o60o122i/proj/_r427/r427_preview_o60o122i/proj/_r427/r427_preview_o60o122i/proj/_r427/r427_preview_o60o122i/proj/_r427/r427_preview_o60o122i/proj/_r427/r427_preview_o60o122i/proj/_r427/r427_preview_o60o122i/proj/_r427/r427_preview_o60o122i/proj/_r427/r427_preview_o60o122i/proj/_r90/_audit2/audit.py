# -*- coding: utf-8 -*-
"""R90 跨家族审计（deepseek）：独立重算 C11 五 FAIL 根因 / 伪造洞 / 窗口上限。
不读主会话 JSON，不 import 主会话脚本。只 import 被审对象本身（门禁的 verifier）。
所有临时文件在 /tmp/r90audit/ 下。"""
import io, os, re, sys, json, hashlib, shutil

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
TMP = '/tmp/r90audit'
os.makedirs(TMP, exist_ok=True)
FAILS = []
NCHECK = 0
def chk(cond, msg):
    global NCHECK
    NCHECK += 1
    print(('  PASS ' if cond else '  FAIL ') + msg)
    if not cond:
        FAILS.append(msg)
    return cond

def rd(p):
    return io.open(p, 'r', encoding='utf-8', newline='').read()   # 保留原始换行

# ---------- T0: 独立解析 _ROUND_ROWS（不 import，用文本正则） ----------
print('== T0 window table (independent parse of recheck_verify.py source)')
src = rd(os.path.join(R14, 'recheck_verify.py'))
rows = re.findall(r"^\s*\((\d+),\s*'(\d{6})',\s*'(\d{6})'", src, re.M)
wins = {int(a): (b, c) for a, b, c in rows}
print('  parsed rows=%d  min=%d  max=%d  keys=%s' % (len(rows), min(wins), max(wins), sorted(wins)))
chk(len(rows) == 22, 'T0.1 _ROUND_ROWS 行数 == 22 (独立计数 %d ; 应为 35-40 + 42-57 = 6+16)' % len(rows))
chk(min(wins) == 35 and max(wins) == 57, 'T0.2 最小轮 R%d 最大轮 R%d (期望 R35 / R57)' % (min(wins), max(wins)))
chk(41 not in wins, 'T0.3 表中无 R41（注释声明 r41 无 before 快照）')
chk(wins[54] == ('173400', '174146'), 'T0.4 R54 = [%s,%s) 期望 (173400,174146)' % wins[54])
chk(wins[55] == ('174146', '174645'), 'T0.5 R55 = [%s,%s) 期望 (174146,174645)' % wins[55])
chk(wins[56] == ('174645', '174854'), 'T0.6 R56 = [%s,%s) 期望 (174645,174854)' % wins[56])
chk(wins[57] == ('174854', '235959'), 'T0.7 R57 = [%s,%s) 期望 (174854,235959)' % wins[57])
# 连续性：每条 end == 下一条 start（除 R55 与 R56 的断层需另查）
seq = [int(a) for a, _, _ in rows]
gaps = [(seq[i], seq[i+1]) for i in range(len(seq)-1) if seq[i+1] != seq[i]+1]
print('  round-no gaps: %s (R41 缺表属声明行为)' % gaps)
chk(gaps == [(40, 42)], 'T0.8 唯一号缺是 40->42 (实际 %s)' % gaps)

# ---------- T1: 五条自述行独立定位 ----------
print('== T1 self-description lines (own regex, explicit \\r handling)')
dr_raw = rd(os.path.join(R14, 'DISC_RECHECK.tsv'))
dr_lines = dr_raw.split('\n')
dr = {}
for i, ln in enumerate(dr_lines[1:], start=2):
    c = ln.split('\t')
    if len(c) == 7 and c[0].strip().isdigit():
        dr[int(c[0])] = (i, c)
TARGETS = [3, 4, 22, 27, 28]
MYLINE = re.compile(r'DISC_RECHECK discipline=(\d+) round=(R\d{2,3}) at=(\S+) '
                    r'anchors=(sha256:[0-9a-f]{64}) conclusion=(\S+?)\r?$')
found = {}
crlf_hit = 0
for n in TARGETS:
    li, c = dr[n]
    prod = c[4].strip().replace('\\', '/')
    ap = os.path.join(ROOT, prod)
    raw = io.open(ap, 'rb').read()
    has_crlf = b'\r\n' in raw
    txt = raw.decode('utf-8', 'replace')
    # 注意：显式用 split('\n') 而不是 splitlines()，保留 \r 让正则的 \r?$ 处理
    hits = []
    for k, ln in enumerate(txt.split('\n'), start=1):
        if ln.lstrip().startswith('DISC_RECHECK') or 'DISC_RECHECK discipline=' in ln:
            if ln.endswith('\r'):
                crlf_hit += 1
            m = MYLINE.search(ln)
            if m and int(m.group(1)) == n:
                hits.append((k, m.group(2), m.group(3), m.group(4), m.group(5),
                             ln.endswith('\r')))
    found[n] = (prod, hits, has_crlf)
    print('  disc %-3d file=%s CRLF=%s hits=%d' % (n, prod.split('/')[-2] + '/' + prod.split('/')[-1],
                                                   has_crlf, len(hits)))
    for h in hits:
        print('        line %d round=%s at=%s concl=%s lineCR=%s' % (h[0], h[1], h[2], h[4], h[5]))

chk(all(len(found[n][1]) == 1 for n in TARGETS),
    'T1.1 5 条纪律各恰好 1 条自述行 (实际 %s)' % {n: len(found[n][1]) for n in TARGETS})
rounds_ok = all(found[n][1][0][1] == 'R55' for n in TARGETS)
chk(rounds_ok, 'T1.2 round 字段均 == R55')
exp_at = {3: '2026-11-22T17:39:19+08:00', 4: '2026-11-22T17:40:02+08:00',
          22: '2026-11-22T17:39:19+08:00', 27: '2026-11-22T17:39:19+08:00',
          28: '2026-11-22T17:39:19+08:00'}
for n in TARGETS:
    chk(found[n][1][0][2] == exp_at[n], 'T1.3 disc %d at == %s (实际 %s)' % (n, exp_at[n], found[n][1][0][2]))
n_3919 = sum(1 for n in TARGETS if found[n][1][0][2] == '2026-11-22T17:39:19+08:00')
chk(n_3919 == 4, 'T1.4 at=17:39:19 的条数 == 4 (实际 %d)，at=17:40:02 的 1 条' % n_3919)
print('  T1.5 我扫描中踩到的 CRLF 行数 = %d ; 含 CRLF 的产物文件 = %s'
      % (crlf_hit, [n for n in TARGETS if found[n][2]]))

# T1.6 反控（d）：同一文件用「不含 \r? 的天真正则」扫，验证会漏行
NAIVE = re.compile(r'DISC_RECHECK discipline=(\d+) round=(R\d{2,3}) at=(\S+) '
                   r'anchors=(sha256:[0-9a-f]{64}) conclusion=(\S+)$')
naive_miss = []
for n in TARGETS:
    li, c = dr[n]
    ap = os.path.join(ROOT, c[4].strip().replace('\\', '/'))
    txt = io.open(ap, 'rb').read().decode('utf-8', 'replace')
    got = [ln for ln in txt.split('\n')
           if (lambda m: m and int(m.group(1)) == n)(NAIVE.search(ln))]
    if len(got) != 1:
        naive_miss.append(n)
print('  T1.6 用不处理 \\r 的天真正则(split(\'\\n\')+$)：漏行的纪律号 = %s' % naive_miss)
chk(naive_miss == [27], 'T1.6 天真 CRLF 正则漏掉且仅漏掉纪律 27（实际 %s）' % naive_miss)
chk('\\r?' in rd(os.path.join(R14, 'recheck_verify.py')) or
    'splitlines' in rd(os.path.join(R14, 'recheck_verify.py')),
    'T1.7 被审 verifier 用 splitlines()（自动剥 \\r），故其自身不因 CRLF 漏行')

# ---------- import 被审 verifier ----------
sys.path.insert(0, R14)
import recheck_verify as V
chk(sorted(V.ROUND_WINDOWS) == sorted(wins), 'T2.0 import 后 ROUND_WINDOWS 与我的独立解析一致')
chk(all(V.ROUND_WINDOWS[k][0].strftime('%H%M%S') == wins[k][0] and
        V.ROUND_WINDOWS[k][1].strftime('%H%M%S') == wins[k][1] for k in wins),
    'T2.1 逐条窗口起止与源码文本一致')

def mkprod(name, lines):
    p = os.path.join(TMP, name)
    with io.open(p, 'w', encoding='utf-8', newline='') as f:
        f.write('\n'.join(lines) + '\n')
    return p

def mkrow(n, prod_abs=None, disc_override=None):
    li, c = dr[n]
    r = list(c)
    if prod_abs:
        r[4] = prod_abs
    if disc_override:
        r[0] = disc_override
    return r

def anchor_for(n):
    return 'sha256:' + hashlib.sha256(dr[n][1][3].encode('utf-8')).hexdigest()

# ---------- 结论一 c：改 round 正反控 ----------
print('== T3 结论一(c) 正反控：round 改 R54 / 改回 R55')
res = {}
for n in TARGETS:
    li, c = dr[n]
    prod = c[4].strip().replace('\\', '/')
    src_lines = io.open(os.path.join(ROOT, prod), encoding='utf-8', newline='').read().split('\n')
    def rewrite(roundtag):
        out = []
        for ln in src_lines:
            if ln.lstrip().startswith('DISC_RECHECK') and re.search(r'\bdiscipline=%d\b' % n, ln):
                ln = re.sub(r'round=R\d{2,3}', 'round=%s' % roundtag, ln.rstrip('\r'))
            out.append(ln)
        return out
    p54 = mkprod('prod_%d_R54.txt' % n, rewrite('R54'))
    p55 = mkprod('prod_%d_R55.txt' % n, rewrite('R55'))
    ok54, d54 = V.verify_recheck_line(ROOT, mkrow(n, p54))
    ok55, d55 = V.verify_recheck_line(ROOT, mkrow(n, p55))
    res[n] = (ok54, ok55)
    print('  disc %-3d R54 -> ok=%-5s | %s' % (n, ok54, d54[:110]))
    print('           R55 -> ok=%-5s | %s' % (ok55, d55[:110]))
    chk(ok54 is True, 'T3.%d disc %d round=R54(at 不变) 返回 True' % (n, n))
    chk(ok55 is False, 'T3.%d disc %d round=R55 返回 False' % (n, n))

# 原始行（真实产物）跑一遍，复现门禁 FAIL 原因串
print('== T4 原始行（真实产物、未改动）')
for n in TARGETS:
    ok, d = V.verify_recheck_line(ROOT, dr[n][1])
    print('  disc %-3d ok=%-5s %s' % (n, ok, d[:120]))
    chk(ok is False, 'T4.%d disc %d 原始行 ok=False（门禁 FAIL 根因）' % (n, n))
    chk('R4 at outside R055 window' in d, 'T4.%d disc %d 失败原因串为 R4 at outside R055 window' % (n, n))

# ---------- 结论二：伪造洞 ----------
print('== T5 结论二：伪造洞（纪律 28，产物在 R88 目录，但临时文件在 /tmp）')
n = 28
a28 = anchor_for(28)
cases = [
    ('forge_R55_174400', 'R55', '2026-11-22T17:44:00+08:00', True),
    ('forge_R56_174730', 'R56', '2026-11-22T17:47:30+08:00', True),
    ('forge_R56_174400', 'R56', '2026-11-22T17:44:00+08:00', False),
]
for name, rtag, at, expect in cases:
    line = ('DISC_RECHECK discipline=28 round=%s at=%s anchors=%s conclusion=PASS'
            % (rtag, at, a28))
    p = mkprod(name + '.tmp', ['# forged fixture in /tmp', line])
    ok, d = V.verify_recheck_line(ROOT, mkrow(28, p))
    print('  %-18s round=%s at=%s -> ok=%-5s expect=%-5s | %s'
          % (name, rtag, at[11:19], ok, expect, d[:110]))
    chk(ok is expect, 'T5 %s ok=%s (期望 %s)' % (name, ok, expect))
# 额外：同一个临时文件里同时写 R55 与 R56 两条 discipline=28 行 -> 应 False（R1 唯一性）
p = mkprod('forge_two_lines.tmp', [
    '# forged', 'DISC_RECHECK discipline=28 round=R55 at=2026-11-22T17:44:00+08:00 anchors=%s conclusion=PASS' % a28,
    'DISC_RECHECK discipline=28 round=R56 at=2026-11-22T17:47:30+08:00 anchors=%s conclusion=PASS' % a28])
ok, d = V.verify_recheck_line(ROOT, mkrow(28, p))
print('  two lines in one product -> ok=%-5s | %s' % (ok, d[:110]))
chk(ok is False, 'T5.4 同产物两条纪律 28 行 -> False（R1 唯一性生效）')
# 额外：产物路径指向 /tmp 完全不属仓库（结构上能否被门禁发现）
chk(os.path.abspath('/tmp/r90audit') not in ROOT, 'T5.5 /tmp 路径在仓库外，门禁未做路径约束')
# 额外：把纪律号改到 28 之外但文件仍写 discipline=28 -> R2 应拒
ok, d = V.verify_recheck_line(ROOT, mkrow(28, mkprod('forge_d5.tmp', [
    'DISC_RECHECK discipline=28 round=R55 at=2026-11-22T17:44:00+08:00 anchors=%s conclusion=PASS' % a28]), disc_override='27'))
print('  row disc=27 but file says 28 -> ok=%-5s | %s' % (ok, d[:110]))
chk(ok is False, 'T5.6 R2 discipline 错配 -> False')

# ---------- 结论三：R58 ----------
print('== T6 结论三：R58 及以后')
a28_line = None
for rno in (58, 59, 60, 99):
    line = ('DISC_RECHECK discipline=28 round=R%02d at=2026-11-22T17:55:00+08:00 anchors=%s conclusion=PASS'
            % (rno, a28))
    p = mkprod('forge_R%d.tmp' % rno, ['# fixture', line])
    ok, d = V.verify_recheck_line(ROOT, mkrow(28, p))
    print('  round=R%-3d -> ok=%-5s | %s' % (rno, ok, d[:120]))
    chk(ok is False, 'T6 R%d -> False' % rno)
    if rno == 58:
        chk('no round window' in d, 'T6.1 R58 拒绝理由串含 "no round window"（实际 %r）' % d)
        a28_line = d
# 表内最大轮 R57 应能通过（反控：表不是全封）
line = ('DISC_RECHECK discipline=28 round=R57 at=2026-11-22T17:55:00+08:00 anchors=%s conclusion=PASS' % a28)
p = mkprod('forge_R57.tmp', ['# fixture', line])
ok, d = V.verify_recheck_line(ROOT, mkrow(28, p))
print('  round=R57 -> ok=%-5s | %s' % (ok, d[:110]))
chk(ok is True, 'T6.2 R57（表内最大轮）-> True，证明拒绝是表边界而非其他字段错')

# ---------- T7 附赠：窗口边界闭合性（我发现的额外问题） ----------
print('== T7 附赠：窗口区间闭合性（[start,end) vs [start,end]）')
for rno, at, expect in ((54, '2026-11-22T17:41:46+08:00', None), (55, '2026-11-22T17:41:46+08:00', None),
                        (55, '2026-11-22T17:46:45+08:00', None), (56, '2026-11-22T17:46:45+08:00', None)):
    line = ('DISC_RECHECK discipline=28 round=R%02d at=%s anchors=%s conclusion=PASS' % (rno, at, a28))
    p = mkprod('bound_R%d_%s.tmp' % (rno, at[11:19].replace(':', '')), ['# fixture', line])
    ok, d = V.verify_recheck_line(ROOT, mkrow(28, p))
    print('  round=R%-3d at=%s (恰好边界) -> ok=%-5s' % (rno, at[11:19], ok))
    if ok:
        print('        注意：区间被当作闭区间 [start,end]，与文档声明的 [start,end) 不符')

print('\n=== SELFTEST/总结 ===')
print('自测项 %d ; FAIL %d' % (NCHECK, len(FAILS)))
for f in FAILS:
    print('  !! ' + f)
json.dump({'ncheck': NCHECK, 'fails': FAILS,
           'found': {str(k): [[v[0], [list(x[:5]) for x in v[1]], v[2]]] for k, v in found.items()},
           'windows': {str(k): list(v) for k, v in wins.items()},
           'res': {str(k): list(v) for k, v in res.items()}},
          io.open('/tmp/r90audit/audit.json', 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
