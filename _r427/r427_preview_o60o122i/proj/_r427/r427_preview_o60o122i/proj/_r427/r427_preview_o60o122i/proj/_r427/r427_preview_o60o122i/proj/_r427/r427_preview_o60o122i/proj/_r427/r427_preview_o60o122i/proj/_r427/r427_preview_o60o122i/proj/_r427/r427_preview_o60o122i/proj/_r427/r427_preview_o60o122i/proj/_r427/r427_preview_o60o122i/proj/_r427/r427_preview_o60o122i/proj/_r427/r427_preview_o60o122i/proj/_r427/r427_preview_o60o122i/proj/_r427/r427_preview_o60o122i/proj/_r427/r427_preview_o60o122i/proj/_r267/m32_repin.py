#!/usr/bin/env python3
# R267 第 2 步：指针同步 + facts_floors 五点重钉 + check_disc C16_FLOORS 313 + gate_runner V633
import hashlib, os, re, csv, io, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = TIER + '/R17_LEAD_BASELINE'
LES = ROOT + '/_r160/facts_floors.py'
GA = ROOT + '/_r161/gate_runner.py'
CK = TIER + '/check_disc.py'
CURMD = TIER + '/FACT_INDEX_CURRENT.md'
V633 = TIER + '/R17_R131_FACTINDEX_V633/FACT_INDEX.tsv'

def sha(b): return hashlib.sha256(b).hexdigest()
def rd(p): return open(p, 'rb').read()
def backup(path, tag):
    b = rd(path)
    dst = os.path.join(BASE, os.path.basename(path) + '.before_r267_%s_%s.bak' % (tag, time.strftime('%Y%m%d_%H%M%S')))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    assert rd(dst) == b
    return dst, sha(b), b

ledb = rd(V633)
LED_SHA = sha(ledb)
LED_BYTES = len(ledb)
rows = list(csv.reader(io.StringIO(ledb.decode()), delimiter='\t'))
assert len(rows) == 63 and ledb.count(b'\r') == 0
d = {r[0]: r for r in rows[1:]}
F = d['F58']
S = len(F[1].encode()); L = len(F[4].encode()); E = len(F[3].encode())
print('V633 sha=%s bytes=%d rows=%d S=%d L=%d E=%d' % (LED_SHA, LED_BYTES, len(rows) - 1, S, L, E))

# ---------------- 1. FACT_INDEX_CURRENT.md 指针 ----------------
bk, o, old = backup(CURMD, 'PTR')
txt = old.decode()
assert old.count(b'\r') == 0
def sub1(pat, rep, label, t=None):
    global txt
    t = txt if t is None else t
    n = len(re.findall(pat, t))
    assert n == 1, '%s matched %d' % (label, n)
    txt = re.sub(pat, rep, txt, count=1)
assert 'V632' in txt
txt = txt.replace('R17_R131_FACTINDEX_V632', 'R17_R131_FACTINDEX_V633')
txt = re.sub(r'\| sha256 \| [0-9a-f]{64} \|', '| sha256 | %s |' % LED_SHA, txt, count=1)
txt = re.sub(r'\| 字节数 \| \d+ \|', '| 字节数 | %d |' % LED_BYTES, txt, count=1)
# 声明轮次：把 R266 那一行整行前置为 R267，历史链前缀
m = re.search(r'\| 声明轮次 \| R266（', txt)
assert m, 'decl row not found'
txt = txt[:m.start()] + '| 声明轮次 | R267（V633（F58 追加 R267 组：音频子系统七槽 0x87e720..0x87e738 分属 5 个生命周期单元（启动链 / 重入节流 / AUDIO.MIX 对象 / THEME.MIX 对象 / tick 计算，前七槽 22W/27R）；0x406f70 = 双门 + 自清位节流器（门 1 0x87e75c 重入位、门 2 0x87e728 主对象非空，阈值 0x21=33）；0x4093b0 存根 = QueryPerformanceCounter / timeGetTime 双实现（IAT 0x7e11d4 / 0x7e11d8 / 0x7e1530）；0x87e730 = 惰性初始化计数（2/1 站点、三函数、Focus_Loss / Focus_Restore）；0x87e734 / 0x87e738 = 两个 0x28 B MIX 对象（构造器 0x5b3c20、虚表 0x7edf50）；0x87e738 八写点归 4 宿主（0x479514 / 0x530c09 为真入口）；0x87e8a0 = 经 0x87e89c 虚方法 +0x0c 创建并回填的缓冲接口指针（临界区 + 虚槽 +0x08/+0x24/+0x30/+0x38/+0x48/+0x50）；0x87e720 = 每帧 tick（tan → ×sqrt(2×pow) → ×0.5 → ftol）；订正 R266「26 个消费函数」为 25（7 个是条件跳转落点）；审计 #889 A6/A7 FALSE 与 A5 枚举不全三条全部复算采纳）；历史：R266（' + txt[m.start() + len('| 声明轮次 | R266（'):]
open(CURMD, 'wb').write(txt.encode())
assert rd(CURMD) == txt.encode()
print('PTR OK  %s -> %s' % (o[:12], sha(txt.encode())[:12]))

# ---------------- 2. facts_floors 五点重钉 ----------------
bkl, ol, lb = backup(LES, 'FF')
t = lb.decode()
def sub1b(pat, rep, label):
    global t
    n = len(re.findall(pat, t))
    assert n == 1, '%s matched %d' % (label, n)
    t = re.sub(pat, rep, t, count=1)
sub1b(r"EXPECT_CUR = os\.path\.join\(TIER, 'R17_R131_FACTINDEX_V632', 'FACT_INDEX\.tsv'\)",
      "EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V633', 'FACT_INDEX.tsv')", 'EXPECT_CUR')
sub1b(r"CUR_SHA256 = '[0-9a-f]{64}'", "CUR_SHA256 = '%s'" % LED_SHA, 'CUR_SHA256')
sub1b(r"TOTAL_BYTES = \d+", "TOTAL_BYTES = %d" % LED_BYTES, 'TOTAL_BYTES')
sub1b(r"    'F58': \(31270, 10002\),", "    'F58': (%d, %d)," % (S, L), 'FLOORS.F58')
sub1b(r"    'F58': 2588,", "    'F58': %d," % E, 'EVIDB.F58')
# EVID['F58'] 精确等于台账行
def strip_note(s):
    s = s.strip()
    if s.endswith(')'):
        dd = 0
        for i in range(len(s) - 1, -1, -1):
            if s[i] == ')': dd += 1
            elif s[i] == '(':
                dd -= 1
                if dd == 0: return s[:i].strip()
    return s
cur = [strip_note(x).replace('\\', '/') for x in F[3].split(';') if x.strip()]
m = re.search(r"(    'F58': \[)([^\]]*)(\],)", t)
assert m
newline = "    'F58': [" + ', '.join("'%s'" % x for x in cur) + "],"
t = t[:m.start()] + newline + t[m.end():]
open(LES, 'wb').write(t.encode())
assert rd(LES) == t.encode()
print('facts_floors  %s -> %s  EVID items(F58)=%d' % (ol[:12], sha(t.encode())[:12], len(cur)))

# ---------------- 3. 用模块自身重算 ITEMS/UNIQ/LOST ----------------
def run_master():
    g = {'__file__': LES, '__name__': 'ff'}
    src = open(LES).read(); head = src.split("print('--- facts_floors.py")[0]
    old = sys.argv; sys.argv = ['ff']
    try: exec(compile(head, 'ff', 'exec'), g)
    finally: sys.argv = old
    return g
g = run_master()
items = g['items']; uniq = g['uniq']; lost = g['lost']; lostc = g['lostc']
print('measured ITEMS=%d UNIQ=%d LOST_ITEMS=%d LOST_UNIQ=%d' % (len(items), len(uniq), len(lost), len(lostc)))
t = open(LES).read()
t = re.sub(r"^ITEMS = \d+$", "ITEMS = %d" % len(items), t, count=1, flags=re.M)
t = re.sub(r"^UNIQ = \d+$", "UNIQ = %d" % len(uniq), t, count=1, flags=re.M)
t = re.sub(r"^LOST_ITEMS = \d+$", "LOST_ITEMS = %d" % len(lost), t, count=1, flags=re.M)
t = re.sub(r"^LOST_UNIQ = \d+$", "LOST_UNIQ = %d" % len(lostc), t, count=1, flags=re.M)
open(LES, 'w').write(t)
print('ITEMS/UNIQ/LOST re-pinned')
