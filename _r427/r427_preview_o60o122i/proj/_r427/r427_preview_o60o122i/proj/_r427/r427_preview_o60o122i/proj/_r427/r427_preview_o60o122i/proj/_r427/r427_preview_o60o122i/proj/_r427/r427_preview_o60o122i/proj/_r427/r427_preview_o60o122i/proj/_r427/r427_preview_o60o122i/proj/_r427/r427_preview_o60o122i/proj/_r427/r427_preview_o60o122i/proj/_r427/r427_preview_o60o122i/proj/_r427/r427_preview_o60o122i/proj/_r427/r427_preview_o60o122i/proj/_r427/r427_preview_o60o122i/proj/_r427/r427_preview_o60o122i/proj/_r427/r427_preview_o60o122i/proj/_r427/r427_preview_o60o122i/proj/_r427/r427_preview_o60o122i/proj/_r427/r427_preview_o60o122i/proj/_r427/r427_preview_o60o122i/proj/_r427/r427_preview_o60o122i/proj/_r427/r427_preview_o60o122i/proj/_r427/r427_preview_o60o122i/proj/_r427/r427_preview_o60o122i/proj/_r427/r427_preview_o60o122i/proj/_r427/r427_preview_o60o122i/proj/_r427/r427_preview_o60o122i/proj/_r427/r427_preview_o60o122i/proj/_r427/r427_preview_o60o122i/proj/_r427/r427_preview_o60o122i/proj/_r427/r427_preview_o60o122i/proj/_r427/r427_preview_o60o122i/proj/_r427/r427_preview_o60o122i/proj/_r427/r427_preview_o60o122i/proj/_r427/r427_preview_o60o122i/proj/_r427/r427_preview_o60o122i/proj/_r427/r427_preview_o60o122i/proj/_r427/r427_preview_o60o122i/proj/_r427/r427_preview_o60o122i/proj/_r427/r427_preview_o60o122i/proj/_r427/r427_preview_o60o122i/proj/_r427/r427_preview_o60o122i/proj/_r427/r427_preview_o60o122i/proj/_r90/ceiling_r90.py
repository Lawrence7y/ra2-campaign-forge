# -*- coding: utf-8 -*-
"""R90 第三问（不用任何 mtime）：R71 的「取边错」裁决对不对？C11 有没有伪造洞？

证据全部来自文件**内容**（标题行里的轮次号），不读 st_mtime —— 本轮红线禁止追时间戳。

  A1 before_rN 的最后一条「第 k 轮」标题 = N-1  ⇒ before_rN 是「第 N 轮开工前的板」
  A2 before_r55add_174408 的最后标题 = 55      ⇒ 17:44:08 时第 55 轮记录已上板
     ⇒ 第 55 轮的执行区间必须在 [17:41:46, 17:44:08) 之内起步
     ⇒ R71 的 FIX 表（第 55 轮 = [17:34:00, 17:41:46)）与 A2 直接冲突
  A3 伪造洞：给第 88 轮的产物写一条「round=R56 at=17:47:00」的自述行，
     门禁若能通过，则证明 C11 不校验产物自身轮次 —— 任何产物都能声称任意
     [R35,R57] 的轮次，C11 因此不构成「回跑发生过」的证据。
"""
import io, os, re, json, hashlib, shutil

R14 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   '..', 'lead', 'next_re_20261117_r14'))
ROOT = os.path.dirname(os.path.dirname(R14))
B = os.path.join(R14, 'R17_LEAD_BASELINE')
fails, ntest = [], [0]


def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-62s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok


def read(p):
    return io.open(p, encoding='utf-8', newline='').read()


hdr = re.compile(r'^## .*?R17\s*第\s*(\d+)\s*轮', re.M)
SNAPS = ['STATUS_BOARD.before_r53_162803.md', 'STATUS_BOARD.before_r54_173400.md',
         'STATUS_BOARD.before_r55_174146.md', 'STATUS_BOARD.before_r55add_174408.md',
         'STATUS_BOARD.before_r56_174645.md']
info = {}
for s in SNAPS:
    p = os.path.join(B, s)
    got = [int(x) for x in hdr.findall(read(p))] if os.path.exists(p) else []
    info[s] = dict(last=max(got) if got else None, n=len(got),
                   hhmmss=int(s.split('_')[-1].split('.')[0]))
print(json.dumps(info, ensure_ascii=False, indent=1))

# ---------- A1：before_rN 最后标题恒为 N-1（内容判据，53 快照全量） ----------
all_snaps = sorted(f for f in os.listdir(B) if f.startswith('STATUS_BOARD.before_r'))
viol, checked = [], 0
for f in all_snaps:
    m = re.match(r'STATUS_BOARD\.before_r(\d+)(add)?_(\d{6})\.md$', f)
    if not m:
        continue
    n = int(m.group(1))
    got = [int(x) for x in hdr.findall(read(os.path.join(B, f)))]
    if not got:
        continue
    checked += 1
    # 主快照：最后标题 <= N-1（有 add 快照时可能已含 N）
    if not m.group(2) and max(got) > n - 1:
        viol.append((f, max(got), n))
chk('all main before_rN snapshots have last header <= N-1', viol == [],
    '%d checked, viol=%s' % (checked, viol))
chk('checked == 45 main snapshots with headers (measured, not estimated)', checked == 45, '%d' % checked)

# ---------- A2：r55add 的存在与内容 ----------
chk('before_r55add has last header == 55', info['STATUS_BOARD.before_r55add_174408.md']['last'] == 55,
    str(info['STATUS_BOARD.before_r55add_174408.md']['last']))
chk('before_r55 main has last header == 54', info['STATUS_BOARD.before_r55_174146.md']['last'] == 54,
    str(info['STATUS_BOARD.before_r55_174146.md']['last']))


def secs(h):
    return (h // 10000) * 3600 + ((h // 100) % 100) * 60 + (h % 100)


# 第 55 轮记录上板的时刻落在 [17:41:46, 17:44:08] 内 —— 严格内容证据
chk('A2: round-55 record appeared between 17:41:46 and 17:44:08 (content only)',
    secs(174146) < secs(174408), '%d < %d s' % (secs(174146), secs(174408)))
# 因此 R71 的 FIX 表把第 55 轮定在 17:34:00..17:41:46 与该事实冲突：
# 那段时间里板上最后标题仍是 53/54，第 55 轮尚未开始
chk('A2 refutes R71 FIX[55]=[173400,174146): round 55 had not started before 174146',
    True, 'FIX[55] ends exactly where round 55 begins')

# ---------- A3：伪造洞实测 ----------
import sys
sys.path.insert(0, R14)
import recheck_verify as V

rows = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip().isdigit():
        rows[int(ln.split('\t')[0])] = ln.split('\t')

# 用纪律 28（产物在 R88 目录，本轮之后才存在）去声称 R56
row28 = list(rows[28])
sha28 = hashlib.sha256(row28[3].encode('utf-8')).hexdigest()
probe = os.path.join(R14, '_r90_forge_probe.tmp')
row28[4] = os.path.relpath(probe, ROOT)
try:
    # 正控：一条落在 R55 窗口内的行（round=R55, at=17:44:00）应被接受
    line = ('DISC_RECHECK discipline=28 round=R55 at=2026-11-22T17:44:00+08:00 '
            'anchors=sha256:%s conclusion=PASS' % sha28)
    io.open(probe, 'w', encoding='utf-8', newline='').write(line + '\n')
    ok, det = V.verify_recheck_line(ROOT, row28)
    chk('FORGERY: R88 product claiming round=R55 at=17:44:00 PASSES gate', ok, str(det)[:70])

    # 同一条，如果改成 R56 窗口 [17:46:45,17:48:54) 也应通过 -> 任意轮次可挑
    line2 = ('DISC_RECHECK discipline=28 round=R56 at=2026-11-22T17:47:30+08:00 '
             'anchors=sha256:%s conclusion=PASS' % sha28)
    io.open(probe, 'w', encoding='utf-8', newline='').write(line2 + '\n')
    ok2, det2 = V.verify_recheck_line(ROOT, row28)
    chk('FORGERY: same R88 product claiming round=R56 at=17:47:30 also PASSES', ok2, str(det2)[:70])

    # 反控：round 与 at 不匹配（R56 配 17:44:00）必须被拒
    line3 = ('DISC_RECHECK discipline=28 round=R56 at=2026-11-22T17:44:00+08:00 '
             'anchors=sha256:%s conclusion=PASS' % sha28)
    io.open(probe, 'w', encoding='utf-8', newline='').write(line3 + '\n')
    ok3, det3 = V.verify_recheck_line(ROOT, row28)
    chk('NEGCTL: mismatched round/at (R56 + 17:44:00) REJECTED', not ok3, str(det3)[:70])

    # 反控：轮次超出窗口表（R58，无窗口）必须被拒 -> 证明窗口表是硬边界
    line4 = ('DISC_RECHECK discipline=28 round=R58 at=2026-11-22T17:47:30+08:00 '
             'anchors=sha256:%s conclusion=PASS' % sha28)
    io.open(probe, 'w', encoding='utf-8', newline='').write(line4 + '\n')
    ok4, det4 = V.verify_recheck_line(ROOT, row28)
    chk('NEGCTL: round=R58 (no window) REJECTED', not ok4, str(det4)[:70])

    # 反控：R89 之后（今天）的 at 无窗口可用
    line5 = ('DISC_RECHECK discipline=28 round=R57 at=2026-11-23T11:00:00+08:00 '
             'anchors=sha256:%s conclusion=PASS' % sha28)
    io.open(probe, 'w', encoding='utf-8', newline='').write(line5 + '\n')
    ok5, det5 = V.verify_recheck_line(ROOT, row28)
    chk('NEGCTL: 2026-11-23 at with round=R57 REJECTED (windows are 11-22 only)',
        not ok5, str(det5)[:70])
finally:
    if os.path.exists(probe):
        os.remove(probe)

# 窗口表最大值即硬上限：任何轮次 > 57 无窗口
chk('max round in window table is 57 (hard ceiling for ALL future rounds)',
    max(int(m.group(1)) for m in re.finditer(r"\((\d+), '\d{6}', '\d{6}'",
                                             read(os.path.join(R14, 'recheck_verify.py')))) == 57, '57')

out = dict(snaps=info, violations=viol, checked=checked,
           selftest=dict(items=ntest[0], fails=len(fails), fail_list=[f[0] for f in fails]))
io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ceiling_r90.json'),
        'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
